#!/bin/sh
# WhoisFreaks for Wazuh: remove the connector from a Wazuh manager.
#
#   sudo ./scripts/uninstall.sh [--wazuh-path PATH] [--purge] [--restart]
#
# Removes the code, rules and the ossec.conf blocks (with a backup).
# --purge also deletes the configuration, API key, lists, feed downloads and
# logs. Without it those stay, so a reinstall picks up where it left off.

set -eu

WAZUH_PATH="/var/ossec"
PURGE=0
RESTART=0
while [ $# -gt 0 ]; do
    case "$1" in
        --wazuh-path)
            case "${2:-}" in
                /*) WAZUH_PATH="$2"; shift 2 ;;
                *) echo "--wazuh-path needs an absolute path, for example /opt/wazuh" >&2; exit 2 ;;
            esac ;;
        --purge) PURGE=1; shift ;;
        --restart) RESTART=1; shift ;;
        -h|--help) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

say() { printf '%s\n' "whoisfreaks: $*"; }
[ "$(id -u)" -eq 0 ] || { echo "whoisfreaks: run as root (sudo)" >&2; exit 1; }
SRC="$(cd "$(dirname "$0")/.." && pwd -P)"
PYTHON="${WAZUH_PATH}/framework/python/bin/python3"
[ -x "${PYTHON}" ] || PYTHON="$(command -v python3 || true)"
[ -n "${PYTHON}" ] || { echo "whoisfreaks: no Python 3 found to edit ossec.conf; nothing was removed" >&2; exit 1; }

if [ -f "${WAZUH_PATH}/etc/ossec.conf" ]; then
    "${PYTHON}" "${SRC}/scripts/ossec_conf.py" remove "${WAZUH_PATH}/etc/ossec.conf"
fi
rm -rf "${WAZUH_PATH}/wodles/whoisfreaks"
rm -f "${WAZUH_PATH}/integrations/custom-whoisfreaks" "${WAZUH_PATH}/integrations/custom-whoisfreaks.py"
rm -f "${WAZUH_PATH}/etc/rules/whoisfreaks_rules.xml"
say "removed code, rules and ossec.conf blocks"

if [ "${PURGE}" -eq 1 ]; then
    rm -rf "${WAZUH_PATH}/etc/whoisfreaks" "${WAZUH_PATH}/etc/lists/whoisfreaks" \
           "${WAZUH_PATH}/var/whoisfreaks" "${WAZUH_PATH}/logs/whoisfreaks"
    say "removed configuration, API key, lists, downloads and logs"
    say "kept the ossec.conf backups: ${WAZUH_PATH}/etc/ossec.conf.whoisfreaks-*.bak"
else
    say "kept ${WAZUH_PATH}/etc/whoisfreaks, etc/lists/whoisfreaks, var/whoisfreaks and logs/whoisfreaks (use --purge to delete)"
fi

if [ "${RESTART}" -eq 1 ] && [ -x "${WAZUH_PATH}/bin/wazuh-analysisd" ] \
    && ! "${WAZUH_PATH}/bin/wazuh-analysisd" -t >/dev/null 2>&1; then
    # wazuh-control restart would refuse this configuration too, but its error
    # only points at ossec.log; stop here and say why instead.
    echo "whoisfreaks: the manager was not restarted because wazuh-analysisd -t failed. Run ${WAZUH_PATH}/bin/wazuh-analysisd -t, fix what it reports, then restart the manager" >&2
    exit 1
fi

if [ "${RESTART}" -eq 1 ]; then
    # Wazuh prints its start-up log; show it only when the restart fails. It
    # goes to a file, not a pipe, which a daemon could keep open.
    OUT="$(mktemp)"
    if ! "${WAZUH_PATH}/bin/wazuh-control" restart >"${OUT}" 2>&1; then
        cat "${OUT}" >&2
        rm -f "${OUT}"
        echo "whoisfreaks: the manager did not restart; see ${WAZUH_PATH}/logs/ossec.log" >&2
        exit 1
    fi
    rm -f "${OUT}"
    say "manager restarted"
else
    say "restart the manager to finish: ${WAZUH_PATH}/bin/wazuh-control restart"
fi
