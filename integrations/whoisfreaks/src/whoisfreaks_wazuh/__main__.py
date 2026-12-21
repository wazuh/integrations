"""Allows "python3 -m whoisfreaks_wazuh ..." during development."""

import sys

from .cli import main

sys.exit(main())
