"""WhoisFreaks for Wazuh: alert enrichment called by wazuh-integratord.

The connector library is installed once, under wodles/whoisfreaks/lib, and
shared with the feed job.
"""

import os
import sys

_HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(_HERE), "wodles", "whoisfreaks", "lib"))

from whoisfreaks_wazuh.integration import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main(sys.argv))
