"""WhoisFreaks connector for the Wazuh manager.

Two parts share this package:

* feeds: a scheduled job (Wazuh command wodle) that downloads the WhoisFreaks
  daily stream feeds and turns them into Wazuh CDB lists.
* lookups: an integratord script and a command line tool that call the
  WhoisFreaks lookup API and send the results back into Wazuh as events.
"""

__version__ = "1.0.0"
