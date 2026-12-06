#!/usr/bin/env bash
# =============================================================================
#  UK Cyber Defence - Zeek node: remove the bare-metal installation
# -----------------------------------------------------------------------------
#  Usage : sudo ./uninstall.sh [--purge]
#
#  Stops and removes the sensor's systemd units and scripts. Zeek, the Wazuh
#  agent, the configuration in /etc/zeek-node and Zeek's logs are kept unless
#  --purge is given, which also removes the packages, the repositories, the
#  configuration, the logs and the agent's key. Remove the agent from the
#  Wazuh manager separately.
# =============================================================================

set -Eeuo pipefail
IFS=$'\n\t'
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin DEBIAN_FRONTEND=noninteractive

(( EUID == 0 )) || { echo "Run as root: sudo $0" >&2; exit 1; }
PURGE=0
[[ "${1:-}" == "--purge" ]] && PURGE=1

units=(zeek-health.timer zeek-intel-sync.timer zeek-sync.timer zeek-health.service zeek-intel-sync.service
       zeek-sync.service zeek-recover.service zeek.service zeek-nic-tune.service)
systemctl disable --now "${units[@]}" >/dev/null 2>&1 || true
for u in "${units[@]}"; do rm -f "/etc/systemd/system/${u}"; done
rm -f /etc/systemd/system/wazuh-agent.service.d/zeek-node.conf /etc/logrotate.d/zeek-node
# The automatic-update settings made by install.sh. unattended-upgrades stays
# installed, with the operating system's own settings.
rm -f /etc/apt/apt.conf.d/99zeek-node-auto-upgrades
rmdir /etc/systemd/system/wazuh-agent.service.d 2>/dev/null || true
systemctl daemon-reload
rm -rf /opt/zeek-node /opt/zeek/share/zeek/site/ukcd /opt/zeek/share/zeek/site/ukcd-local.zeek

if (( PURGE )); then
    systemctl disable --now wazuh-agent >/dev/null 2>&1 || true
    apt-mark unhold wazuh-agent >/dev/null 2>&1 || true
    apt-get purge -y -q wazuh-agent 'zeek-*' 'zeekctl-*' || true
    rm -f /etc/apt/sources.list.d/zeek.list /etc/apt/sources.list.d/wazuh.list \
          /etc/apt/preferences.d/zeek-node-wazuh /usr/share/keyrings/zeek.gpg /usr/share/keyrings/wazuh.gpg
    rm -rf /etc/zeek-node /var/lib/zeek-node /opt/zeek /var/ossec
    getent passwd zeek-sync >/dev/null && userdel zeek-sync
    getent passwd zeek >/dev/null && userdel zeek
    echo "purged; remove the agent from the Wazuh manager, and retire the sensor in Pulse, as well"
else
    systemctl restart wazuh-agent >/dev/null 2>&1 || true
    echo "removed the sensor units and scripts; Zeek, the agent, /etc/zeek-node and the logs are kept"
fi
