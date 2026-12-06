#!/usr/bin/env bash
# shellcheck disable=SC2016,SC2034,SC2317,SC2329  # the tests are strings that check() evaluates
# =============================================================================
#  UK Cyber Defence - Zeek node: tests of automatic operating system updates
# -----------------------------------------------------------------------------
#  Usage : tests/os-updates-tests.sh
#
#  Runs bin/zeek-node-os-updates and bin/zeek-node-health in a throwaway
#  container that stands for a sensor installed on the host. It checks that:
#
#    - with the default settings, unattended-upgrades is installed and set
#      to run daily, has origins to install from, excludes Zeek and the
#      Wazuh agent by name, and never restarts the sensor;
#    - OS_AUTO_REBOOT with a time sets the restart, and a value that is not
#      a time is refused and changes nothing;
#    - OS_AUTO_UPDATES=no removes the sensor's apt file;
#    - another apt file that turns the daily run off again is noticed;
#    - the health record reports os_updates and reboot_required, calls the
#      sensor degraded when updates are wanted but not in place, and leaves
#      both fields out in the Docker deployment.
#
#  The daily run itself needs systemd and is not exercised: what is checked
#  is the configuration unattended-upgrades reads. Needs Docker and the
#  package mirror. OS_UPDATES_TEST_IMAGE picks the image (default
#  ubuntu:26.04, the only system install.sh supports).
# =============================================================================

set -uo pipefail
export LC_ALL=C

if [[ "${1:-}" != "--inside" ]]; then
    ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
    exec docker run --rm -v "${ROOT}:/repo:ro" "${OS_UPDATES_TEST_IMAGE:-ubuntu:26.04}" bash /repo/tests/os-updates-tests.sh --inside
fi

# ------------------------------------------------- inside the container ----
export DEBIAN_FRONTEND=noninteractive
apt-get update -q >/dev/null 2>&1 || { echo "cannot reach the package mirror from the test container" >&2; exit 2; }

# A sensor installed on the host, as far as the two scripts can tell.
mkdir -p /opt/zeek-node/bin /opt/zeek-node/lib /opt/zeek/bin /opt/zeek/logs /etc/zeek-node /run/systemd/system
cp /repo/bin/zeek-node-os-updates /repo/bin/zeek-node-health /opt/zeek-node/bin/
cp /repo/lib/common.sh /opt/zeek-node/lib/
cp /repo/VERSION /opt/zeek-node/VERSION
# zeekctl, as the health check reads it: one node, running.
printf '#!/bin/sh\nprintf "Name Type Host Status Pid Started\\nworker-1 worker localhost running 1 now\\n"\n' > /opt/zeek/bin/zeekctl
# systemctl, recording what it is asked (the image has none of its own).
printf '#!/bin/sh\necho "systemctl $*" >> /tmp/systemctl.log\n' > /usr/bin/systemctl
chmod 0755 /opt/zeek/bin/zeekctl /usr/bin/systemctl

readonly CONF=/etc/zeek-node/zeek-node.conf APT_CONF=/etc/apt/apt.conf.d/99zeek-node-auto-upgrades
readonly OSU=/opt/zeek-node/bin/zeek-node-os-updates HEALTH=/opt/zeek-node/bin/zeek-node-health
conf() { printf 'ZEEK_INTERFACES=eth0\n' > "${CONF}"; (( $# == 0 )) || printf '%s\n' "$@" >> "${CONF}"; chmod 0640 "${CONF}"; }
health() { "${HEALTH}" >/dev/null 2>&1; tail -n 1 /opt/zeek/logs/zeek_health.log; }
setting() { apt-config dump | grep -xF "$1"; }

fail=0; n=0
check() {   # $1 = description, $2 = a test that must succeed
    n=$((n + 1))
    if eval "$2" >/dev/null 2>&1; then printf '  PASS %s\n' "$1"; else printf '  FAIL %s\n' "$1"; fail=1; fi
}

conf
check "before anything is set up, the state is off" '[[ "$("${OSU}" --status)" == off ]]'
check "updates wanted but not set up: the sensor is degraded and says why" 'h="$(health)"; grep -qF "\"health\":\"degraded\"" <<< "$h" && grep -qF "\"os_updates\":\"off\"" <<< "$h" && grep -qF "OS_AUTO_UPDATES=yes but automatic updates are not set up" <<< "$h"'
"${OSU}" > /tmp/first.log 2>&1; first_rc=$?
check "the default settings apply" '(( first_rc == 0 )) && [[ -f "${APT_CONF}" && "$("${OSU}" --status)" == on ]]'
check "unattended-upgrades was installed" 'command -v unattended-upgrade'
check "apt is set to install updates daily" 'setting "APT::Periodic::Unattended-Upgrade \"1\";" && setting "APT::Periodic::Update-Package-Lists \"1\";"'
check "the sensor never restarts itself by default" 'setting "Unattended-Upgrade::Automatic-Reboot \"false\";" && grep -q "never restarts itself" /tmp/first.log'
uu="$(unattended-upgrade --dry-run --debug 2>&1)"
check "unattended-upgrades accepts the configuration and has origins to install from" 'grep -qE "^Allowed origins are: .*Ubuntu" <<< "${uu}"'
check "Zeek and the agent are excluded by name" 'grep -qx "Initial blacklist: zeek wazuh-agent" <<< "${uu}"'
check "apt's own timers are enabled" 'grep -qx "systemctl enable --now apt-daily.timer apt-daily-upgrade.timer" /tmp/systemctl.log'
check "the health record says updates are on and no restart is waiting" 'h="$(health)"; grep -qF "\"health\":\"ok\"" <<< "$h" && grep -qF "\"os_updates\":\"on\",\"reboot_required\":\"no\"" <<< "$h"'
touch /run/reboot-required
check "a waiting restart is reported, and the sensor stays ok" 'h="$(health)"; grep -qF "\"reboot_required\":\"yes\"" <<< "$h" && grep -qF "\"health\":\"ok\"" <<< "$h"'
rm -f /run/reboot-required

printf 'APT::Periodic::Unattended-Upgrade "0";\n' > /etc/apt/apt.conf.d/zz-test-off
check "a later apt file that turns the daily run off is noticed" 'o="$("${OSU}" 2>&1)" && grep -q "WARNING: APT::Periodic::Unattended-Upgrade is \"0\"" <<< "$o"'
rm -f /etc/apt/apt.conf.d/zz-test-off

conf OS_AUTO_REBOOT=04:15
check "a restart time is applied" '"${OSU}" && setting "Unattended-Upgrade::Automatic-Reboot \"true\";" && setting "Unattended-Upgrade::Automatic-Reboot-Time \"04:15\";"'
for bad in 24:00 4:15 0415 yes "04:15; reboot"; do
    conf "OS_AUTO_REBOOT=${bad}"
    check "OS_AUTO_REBOOT=${bad} is refused and changes nothing" '! "${OSU}" && grep -qF "Automatic-Reboot-Time \"04:15\"" "${APT_CONF}"'
done
conf OS_AUTO_UPDATES=maybe
check "OS_AUTO_UPDATES=maybe is refused and changes nothing" '! "${OSU}" && [[ -f "${APT_CONF}" ]]'

conf OS_AUTO_UPDATES=no
check "OS_AUTO_UPDATES=no removes the sensor's apt file and nothing else" '"${OSU}" && [[ ! -e "${APT_CONF}" && -f /etc/apt/apt.conf.d/50unattended-upgrades ]] && command -v unattended-upgrade'
check "updates not wanted: the record says off and the sensor is ok" 'h="$(health)"; grep -qF "\"os_updates\":\"off\"" <<< "$h" && grep -qF "\"health\":\"ok\"" <<< "$h"'
check "a second run with nothing to remove succeeds" '"${OSU}"'

conf
check "the Docker deployment reports neither field and is not degraded by them" 'h="$(ZEEK_NODE_CONTAINER=yes health)"; grep -qF "\"health\":\"ok\"" <<< "$h" && ! grep -q "os_updates\|reboot_required" <<< "$h"'
check "the Docker deployment refuses to set the host's updates" '! ZEEK_NODE_CONTAINER=yes "${OSU}" && [[ ! -e "${APT_CONF}" ]]'
check "the script must run as root" '! setpriv --reuid=65534 --regid=65534 --clear-groups "${OSU}"'

if (( fail == 0 )); then echo "all ${n} checks passed"; else echo "some checks FAILED"; sed 's/^/    /' /tmp/first.log | tail -n 15; fi
exit "${fail}"
