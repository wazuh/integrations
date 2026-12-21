"""WhoisFreaks for Wazuh: feed job and operator command line.

Run through the "whoisfreaks" wrapper next to this file, for example:

    /var/ossec/wodles/whoisfreaks/whoisfreaks feeds sync
    /var/ossec/wodles/whoisfreaks/whoisfreaks check --live
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "lib"))

from whoisfreaks_wazuh.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
