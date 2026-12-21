"""Domains kept out of the CDB lists.

The threat feeds name some shared services by host: a phishing page on
docs.google.com, or a link behind t.co, puts that host on the phishing feed.
A DNS query, TLS SNI or HTTP host only carries the host name, so a list match
on those names would raise an alert on every normal visit. They are left out
when the lists are written.

There are two sources:

- DEFAULT_EXCLUSIONS below, updated with the package. Turn them off with
  ``[feeds] default_exclusions = no``.
- The exclude file (``etc/whoisfreaks/exclude.txt`` by default), one entry per
  line. ``example.com`` leaves out that exact name, ``*.example.com`` leaves out
  the name and every name under it, ``!example.com`` takes a name back out of
  the defaults. ``#`` starts a comment.

Exact names are the default because a name under a shared service, such as
evil.pages.dev, is usually one tenant's site and a real indicator.
"""

from __future__ import annotations

import hashlib
import logging
import os
from dataclasses import dataclass
from typing import FrozenSet, Set

from .storage import normalize_domain

LOG = logging.getLogger("whoisfreaks.feeds")

# Shared services and hosting roots seen on the live feeds (December 2026),
# plus their obvious siblings. Exact names only.
DEFAULT_EXCLUSIONS: FrozenSet[str] = frozenset(
    {
        # link shorteners and link pages
        "bit.ly",
        "cutt.ly",
        "goo.gl",
        "is.gd",
        "linktr.ee",
        "lnkd.in",
        "ow.ly",
        "rb.gy",
        "rebrand.ly",
        "shorturl.at",
        "t.co",
        "tinyurl.com",
        # messaging
        "cdn.discordapp.com",
        "discord.com",
        "discord.gg",
        "t.me",
        "telegra.ph",
        "wa.me",
        # documents, forms and file sharing
        "1drv.ms",
        "acrobat.adobe.com",
        "airtable.com",
        "docs.google.com",
        "drive.google.com",
        "dropbox.com",
        "express.adobe.com",
        "form.jotform.com",
        "forms.gle",
        "forms.office.com",
        "jotform.com",
        "onedrive.live.com",
        "pastebin.com",
        "raw.githubusercontent.com",
        "script.google.com",
        "sites.google.com",
        # object storage and IPFS gateways
        "cloudflare-ipfs.com",
        "dweb.link",
        "firebasestorage.googleapis.com",
        "ipfs.io",
        "s3.amazonaws.com",
        "storage.googleapis.com",
        # public suffixes listed as domains
        "pp.ua",
    }
)

# Root names of hosting platforms. The root itself is left out of the lists,
# while every name under it (evil.pages.dev) stays: that is one tenant's site.
HOSTING_ROOTS: FrozenSet[str] = frozenset(
    {
        "csb.app",
        "edgeone.app",
        "edgeone.dev",
        "firebaseapp.com",
        "github.io",
        "herokuapp.com",
        "netlify.app",
        "pages.dev",
        "surge.sh",
        "trycloudflare.com",
        "vercel.app",
        "web.app",
        "workers.dev",
    }
)
DEFAULT_EXCLUSIONS = DEFAULT_EXCLUSIONS | HOSTING_ROOTS

# Registered domains whose subdomains belong to different customers of one
# provider. A WHOIS of such a domain describes the provider (Vercel, Amazon),
# never the site under it, so enrichment does not spend credits on it.
SHARED_PLATFORM_DOMAINS: FrozenSet[str] = HOSTING_ROOTS | frozenset(
    {
        "000webhostapp.com",
        "amazonaws.com",
        "appspot.com",
        "azurewebsites.net",
        "blogspot.com",
        "dweb.link",
        "fly.dev",
        "glitch.me",
        "googleapis.com",
        "ngrok-free.app",
        "ngrok.io",
        "onrender.com",
        "r2.dev",
        "repl.co",
        "webflow.io",
        "weebly.com",
        "wixsite.com",
    }
)


@dataclass(frozen=True)
class Exclusions:
    exact: FrozenSet[str] = frozenset()
    suffixes: FrozenSet[str] = frozenset()

    def __contains__(self, name: object) -> bool:
        if not isinstance(name, str):
            return False
        if name in self.exact:
            return True
        if self.suffixes:
            if name in self.suffixes:
                return True
            dot = name.find(".")
            while dot != -1:
                if name[dot + 1 :] in self.suffixes:
                    return True
                dot = name.find(".", dot + 1)
        return False

    def __len__(self) -> int:
        return len(self.exact) + len(self.suffixes)

    @property
    def fingerprint(self) -> str:
        """Changes whenever the effective set changes, so lists get rewritten."""
        text = "\n".join(sorted(self.exact) + sorted(f"*.{s}" for s in self.suffixes))
        return hashlib.sha256(text.encode("utf-8")).hexdigest()


def parse_exclusions(lines, *, defaults: bool = True, source: str = "exclude file") -> Exclusions:
    exact: Set[str] = set(DEFAULT_EXCLUSIONS) if defaults else set()
    suffixes: Set[str] = set()
    for lineno, raw in enumerate(lines, 1):
        text = raw.split("#", 1)[0].strip()
        if not text:
            continue
        negate = text.startswith("!")
        if negate:
            text = text[1:].strip()
        wildcard = text.startswith("*.")
        name = normalize_domain(text)
        if not name or "." not in name:
            LOG.warning("%s line %d: not a domain name, ignored: %r", source, lineno, raw.strip())
            continue
        if negate:
            (suffixes if wildcard else exact).discard(name)
        elif wildcard:
            suffixes.add(name)
        else:
            exact.add(name)
    return Exclusions(frozenset(exact), frozenset(suffixes))


def load_exclusions(path: str, *, defaults: bool = True) -> Exclusions:
    """Defaults plus the exclude file. A missing file is fine; an unreadable one is logged."""
    lines = []
    if path:
        try:
            with open(path, encoding="utf-8") as fh:
                lines = fh.readlines()
        except FileNotFoundError:
            pass
        except (OSError, UnicodeDecodeError) as exc:
            LOG.warning("cannot read the exclude file %s: %s; using the defaults only", path, exc)
    return parse_exclusions(lines, defaults=defaults, source=path or "exclude file")


def exclude_path(cfg) -> str:
    """The exclude file from [feeds] exclude_file, or the default next to the config."""
    return cfg.feeds.exclude_file or os.path.join(
        cfg.wazuh.path, "etc", "whoisfreaks", "exclude.txt"
    )
