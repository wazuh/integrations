#!/bin/sh
# WhoisFreaks for Wazuh: installer for a Wazuh 4.x manager.
#
#   sudo ./scripts/install.sh [options]
#
#   --wazuh-path PATH    Wazuh install directory (default /var/ossec)
#   --configure-ossec    add the lists, integration and wodle to ossec.conf
#                        (a backup is written first; safe to run twice)
#   --worker             cluster worker node: leave the feed wodle out, the
#                        master downloads the feeds and the cluster copies them
#   --set-api-key        read the API key from standard input and store it in
#                        etc/whoisfreaks/api_key (nothing is echoed)
#   --restart            restart the manager at the end
#   --force              install on a version this release was not tested on
#
# Run it again to upgrade: code, rules and the config example are replaced;
# your whoisfreaks.conf, API key, lists and feed progress are kept.

set -eu

# Temporary files of this run, removed however the script ends.
TMPKEY=""
EMPTY_LIST=""
cleanup() {
    for f in "${TMPKEY}" "${EMPTY_LIST}"; do
        if [ -n "${f}" ]; then rm -f -- "${f}"; fi
    done
}
trap cleanup EXIT

WAZUH_PATH="/var/ossec"
CONFIGURE_OSSEC=0
SET_KEY=0
RESTART=0
FORCE=0
WORKER=0

while [ $# -gt 0 ]; do
    case "$1" in
        --wazuh-path)
            case "${2:-}" in
                /*) WAZUH_PATH="$2"; shift 2 ;;
                *) echo "--wazuh-path needs an absolute path, for example /opt/wazuh" >&2; exit 2 ;;
            esac ;;
        --configure-ossec) CONFIGURE_OSSEC=1; shift ;;
        --set-api-key) SET_KEY=1; shift ;;
        --restart) RESTART=1; shift ;;
        --force) FORCE=1; shift ;;
        --worker) WORKER=1; shift ;;
        -h|--help) sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

say() { printf '%s\n' "whoisfreaks: $*"; }
die() { printf '%s\n' "whoisfreaks: error: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root (sudo)"
SRC="$(cd "$(dirname "$0")/.." && pwd -P)"
[ -f "${SRC}/src/whoisfreaks_wazuh/__init__.py" ] || die "run from an extracted release folder"
if [ ! -x "${WAZUH_PATH}/bin/wazuh-control" ] && [ -x /var/wazuh-manager/bin/wazuh-manager-control ]; then
    die "found Wazuh 5.x at /var/wazuh-manager. This release supports Wazuh manager 4.8 to 4.14 only."
fi
[ -x "${WAZUH_PATH}/bin/wazuh-control" ] || die "no Wazuh install at ${WAZUH_PATH}"
[ -x "${WAZUH_PATH}/bin/wazuh-analysisd" ] || die "${WAZUH_PATH} is not a Wazuh manager (agents are not supported)"
id wazuh >/dev/null 2>&1 || die "the wazuh user does not exist"

# version check ----------------------------------------------------------------
VERSION="$("${WAZUH_PATH}/bin/wazuh-control" info -v 2>/dev/null | tr -d 'v' || true)"
MAJOR="$(echo "${VERSION}" | cut -d. -f1)"
MINOR="$(echo "${VERSION}" | cut -d. -f2)"
say "Wazuh ${VERSION:-unknown} at ${WAZUH_PATH}"
if [ -z "${MAJOR}" ]; then
    say "warning: could not read the Wazuh version"
elif [ "${MAJOR}" -ge 5 ]; then
    [ "${FORCE}" -eq 1 ] || die "Wazuh ${VERSION} is not supported yet: 5.x replaced analysisd, integratord and XML rules. Use --force only for testing."
    say "warning: Wazuh 5.x is not supported; continuing because of --force"
elif [ "${MAJOR}" -lt 4 ] || { [ "${MAJOR}" -eq 4 ] && [ "${MINOR}" -lt 8 ]; }; then
    [ "${FORCE}" -eq 1 ] || die "Wazuh ${VERSION} is older than 4.8, the oldest tested version. Use --force to install anyway."
    say "warning: untested Wazuh version ${VERSION}"
elif [ "${MAJOR}" -eq 4 ] && [ "${MINOR}" -lt 13 ]; then
    say "note: Wazuh before 4.13 has no live ruleset reload; the manager restarts when a feed list changes"
fi

PYTHON="${WAZUH_PATH}/framework/python/bin/python3"
[ -x "${PYTHON}" ] || PYTHON="$(command -v python3 || true)"
[ -n "${PYTHON}" ] || die "no Python 3 found"

# helpers ----------------------------------------------------------------------
# Some target folders belong to the wazuh user (etc/, etc/lists, etc/rules,
# logs/, var/whoisfreaks). Root never writes through a symbolic link found
# there: a link left by another user could point anywhere on the host.
nolink() {  # nolink <path>: stop when path is a symbolic link
    [ ! -L "$1" ] || die "$1 is a symbolic link; remove it and run the installer again"
}
put() {  # put <mode> <owner> <src> <dst>: replace dst with a fresh copy
    nolink "$4"
    rm -f "$4"
    install -m "$1" -o "${2%%:*}" -g "${2##*:}" "$3" "$4"
}
mkd() {  # mkd <mode> <owner> <dir>
    nolink "$3"
    mkdir -p "$3"
    nolink "$3"
    chown -h "$2" "$3"
    chmod "$1" "$3"
}
newfile() {  # newfile <mode> <owner> <path>: create an empty file if missing
    nolink "$3"
    [ -e "$3" ] || install -m "$1" -o "${2%%:*}" -g "${2##*:}" /dev/null "$3"
}

WODLE="${WAZUH_PATH}/wodles/whoisfreaks"
LIB="${WODLE}/lib/whoisfreaks_wazuh"
CONF_DIR="${WAZUH_PATH}/etc/whoisfreaks"
LISTS="${WAZUH_PATH}/etc/lists/whoisfreaks"

# code -------------------------------------------------------------------------
say "installing code to ${WODLE}"
mkd 750 root:wazuh "${WODLE}"
mkd 750 root:wazuh "${WODLE}/lib"
rm -rf "${LIB}.new"
mkd 750 root:wazuh "${LIB}.new"
for f in "${SRC}"/src/whoisfreaks_wazuh/*.py; do
    put 640 root:wazuh "$f" "${LIB}.new/$(basename "$f")"
done
rm -rf "${LIB}.old"
[ -d "${LIB}" ] && mv "${LIB}" "${LIB}.old"
mv "${LIB}.new" "${LIB}"
rm -rf "${LIB}.old"
put 750 root:wazuh "${SRC}/packaging/wodles/whoisfreaks/whoisfreaks" "${WODLE}/whoisfreaks"
put 640 root:wazuh "${SRC}/packaging/wodles/whoisfreaks/whoisfreaks.py" "${WODLE}/whoisfreaks.py"
put 750 root:wazuh "${SRC}/packaging/integrations/custom-whoisfreaks" "${WAZUH_PATH}/integrations/custom-whoisfreaks"
put 640 root:wazuh "${SRC}/packaging/integrations/custom-whoisfreaks.py" "${WAZUH_PATH}/integrations/custom-whoisfreaks.py"
"${PYTHON}" -m compileall -q "${WODLE}/lib" >/dev/null 2>&1 || say "warning: could not precompile the library"
find "${WODLE}/lib" -name '__pycache__' -type d -exec chown root:wazuh {} + -exec chmod 750 {} + 2>/dev/null || true
find "${WODLE}/lib" -name '*.pyc' -exec chown root:wazuh {} + -exec chmod 640 {} + 2>/dev/null || true

# rules ------------------------------------------------------------------------
say "installing rules to ${WAZUH_PATH}/etc/rules/whoisfreaks_rules.xml"
put 660 wazuh:wazuh "${SRC}/ruleset/rules/whoisfreaks_rules.xml" "${WAZUH_PATH}/etc/rules/whoisfreaks_rules.xml"

# config, key, folders ---------------------------------------------------------
mkd 750 root:wazuh "${CONF_DIR}"
for f in whoisfreaks.conf exclude.txt api_key; do nolink "${CONF_DIR}/${f}"; done
put 640 root:wazuh "${SRC}/config/whoisfreaks.conf.example" "${CONF_DIR}/whoisfreaks.conf.example"
if [ ! -f "${CONF_DIR}/whoisfreaks.conf" ]; then
    put 640 root:wazuh "${SRC}/config/whoisfreaks.conf.example" "${CONF_DIR}/whoisfreaks.conf"
    say "created ${CONF_DIR}/whoisfreaks.conf"
else
    say "kept your ${CONF_DIR}/whoisfreaks.conf"
fi
if [ ! -f "${CONF_DIR}/exclude.txt" ]; then
    put 640 root:wazuh "${SRC}/config/exclude.txt.example" "${CONF_DIR}/exclude.txt"
    say "created ${CONF_DIR}/exclude.txt"
fi
newfile 640 root:wazuh "${CONF_DIR}/api_key"
chown -h root:wazuh "${CONF_DIR}/api_key"
chmod 640 "${CONF_DIR}/api_key"

if [ "${SET_KEY}" -eq 1 ]; then
    if [ -t 0 ]; then
        printf 'WhoisFreaks API key (input hidden): '
        # Turn echo back on even when the prompt is interrupted with Ctrl-C.
        trap 'stty echo; cleanup' EXIT
        trap 'stty echo; exit 130' INT TERM
        stty -echo
        IFS= read -r KEY || true
        stty echo
        trap cleanup EXIT
        trap - INT TERM
        printf '\n'
    else
        IFS= read -r KEY || true
    fi
    [ -n "${KEY:-}" ] || die "no API key given"
    OLD_UMASK="$(umask)"
    umask 077
    # A new file then a rename: the key never goes through an existing file.
    TMPKEY="$(mktemp "${CONF_DIR}/.api_key.XXXXXX")"
    printf '%s\n' "${KEY}" > "${TMPKEY}"
    unset KEY
    umask "${OLD_UMASK}"
    chown root:wazuh "${TMPKEY}"
    chmod 640 "${TMPKEY}"
    mv -f "${TMPKEY}" "${CONF_DIR}/api_key"
    TMPKEY=""
    say "API key stored in ${CONF_DIR}/api_key"
fi

# The Wazuh API, and with it the dashboard's CDB Lists page, refuses an empty
# list file. Until the first download a list holds one name under .invalid,
# which never resolves (the library writes the same line, see storage.py).
EMPTY_LIST="$(mktemp)"
printf 'whoisfreaks-empty-list.invalid:0\n' >"${EMPTY_LIST}"
mkd 770 wazuh:wazuh "${LISTS}"
for feed in phishing malware spam nrd_gtld nrd_cctld; do
    nolink "${LISTS}/${feed}"
    [ -s "${LISTS}/${feed}" ] || put 660 wazuh:wazuh "${EMPTY_LIST}" "${LISTS}/${feed}"
done
rm -f "${EMPTY_LIST}"
EMPTY_LIST=""
mkd 770 wazuh:wazuh "${WAZUH_PATH}/var/whoisfreaks"
mkd 770 wazuh:wazuh "${WAZUH_PATH}/logs/whoisfreaks"
# The connector works as the wazuh user. Files that an older release wrote
# as root (state, downloads, logs) are handed over; -h and the default -P
# change links themselves and never follow them.
chown -R -h wazuh:wazuh "${LISTS}" "${WAZUH_PATH}/var/whoisfreaks" "${WAZUH_PATH}/logs/whoisfreaks"

# ossec.conf -------------------------------------------------------------------
if [ "${CONFIGURE_OSSEC}" -eq 1 ]; then
    if [ "${WORKER}" -eq 1 ]; then
        "${PYTHON}" "${SRC}/scripts/ossec_conf.py" add "${WAZUH_PATH}/etc/ossec.conf" "${SRC}/config/ossec.conf.snippet.xml" --no-wodle --wazuh-path "${WAZUH_PATH}"
    else
        "${PYTHON}" "${SRC}/scripts/ossec_conf.py" add "${WAZUH_PATH}/etc/ossec.conf" "${SRC}/config/ossec.conf.snippet.xml" --wazuh-path "${WAZUH_PATH}"
    fi
else
    say "ossec.conf not changed. Rerun with --configure-ossec, or add config/ossec.conf.snippet.xml by hand."
fi

# check the rules load before anything restarts --------------------------------
CONFIG_OK=1
if [ -x "${WAZUH_PATH}/bin/wazuh-analysisd" ]; then
    if "${WAZUH_PATH}/bin/wazuh-analysisd" -t >/dev/null 2>&1; then
        say "configuration test passed (wazuh-analysisd -t)"
    else
        CONFIG_OK=0
        say "warning: wazuh-analysisd -t reported a problem; run it by hand before restarting"
    fi
fi

if [ "${RESTART}" -eq 1 ]; then
    # wazuh-control restart would refuse this configuration too, but its error
    # only points at ossec.log; stop here and say why instead.
    [ "${CONFIG_OK}" -eq 1 ] || die "the manager was not restarted because wazuh-analysisd -t failed. Run ${WAZUH_PATH}/bin/wazuh-analysisd -t, fix what it reports, then restart the manager"
    say "restarting the manager"
    # Wazuh prints its start-up log; show it only when the restart fails. It
    # goes to a file, not a pipe: the feed job that starts with the manager
    # inherits the output, and a pipe would keep this script waiting for it.
    OUT="$(mktemp)"
    if ! "${WAZUH_PATH}/bin/wazuh-control" restart >"${OUT}" 2>&1; then
        cat "${OUT}" >&2
        rm -f "${OUT}"
        die "the manager did not restart; see ${WAZUH_PATH}/logs/ossec.log"
    fi
    rm -f "${OUT}"
fi

say "done. Next steps:"
[ "${RESTART}" -eq 1 ] || say "  Restart the manager once so ossec.conf changes load: ${WAZUH_PATH}/bin/wazuh-control restart"
[ -s "${CONF_DIR}/api_key" ] || say "  API key:  sudo ${SRC}/scripts/install.sh --set-api-key"
say "  Check:    sudo ${WODLE}/whoisfreaks check --live"
if [ "${WORKER}" -eq 1 ]; then
    say "  Feeds:    run on the master; the cluster copies the lists to this worker"
elif [ "${CONFIGURE_OSSEC}" -eq 1 ]; then
    say "  Feeds:    the wodle runs at start and every 6 hours; to run now: sudo ${WODLE}/whoisfreaks feeds sync"
else
    say "  Feeds:    sudo ${WODLE}/whoisfreaks feeds sync (it runs on its own once the ossec.conf blocks are in)"
fi
