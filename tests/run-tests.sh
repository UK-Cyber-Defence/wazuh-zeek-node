#!/usr/bin/env bash
# =============================================================================
#  UK Cyber Defence - Zeek node: end-to-end test
# -----------------------------------------------------------------------------
#  Usage : sudo tests/run-tests.sh /path/to/UK-Cyber-Defence/wazuh [--keep]
#
#  Needs a Linux host with Docker, tcpreplay, iproute2 and python3-scapy
#  (and openssl with DEPLOY=bare). Runs everything on the test host only;
#  nothing is sent elsewhere. It tests one of the two ways the sensor is
#  deployed, chosen with DEPLOY.
#
#  DEPLOY=docker (the default), the Docker deployment:
#
#    1. builds both images;
#    2. starts a throwaway Wazuh manager (wazuh/wazuh-manager, same version as
#       the agent) with enrolment by password, and deploys the given ruleset
#       to it with that repository's own declare-lists.sh and deploy.sh;
#    3. creates a veth pair (zt-cap0/zt-cap1), starts the node with compose
#       capturing on zt-cap0, and seeds the intel files from the ruleset's
#       lists (--source, no download);
#    4. replays tests/gen-test-pcap.py's capture into zt-cap1;
#    5. checks that every expected rule raised an alert on the manager.
#
#  DEPLOY=bare, the installation on the host: step 1 is left out, and in
#  step 3 install.sh is run in a clean Ubuntu 26.04 container as it would be
#  on a server, with a stand-in for Pulse to enrol with (tests/pulse-mock.py),
#  and Zeek and the agent are then started as their units would start them.
#  A container has no systemd: a stand-in systemctl records what install.sh
#  asks for, so the units themselves, the timers and --firewall are not
#  exercised. The sensor is installed with ZEEK_ICS=no, because ZEEK_ICS=yes
#  on the host compiles the parsers, which takes too long for a test; the
#  ICS rules are still tested through Zeek's own analysers. At the end
#  uninstall.sh is run and what it leaves is checked.
#
#  --keep leaves the containers, volumes and veth pair for inspection.
#  Behind a TLS-inspecting proxy set BUILD_CA=/path/to/ca.pem.
#  ICS_PARSERS=no builds the Zeek image without the ICSNPP parsers, which
#  saves most of the build time; the ICS rules are still tested through
#  Zeek's own Modbus analyser.
# =============================================================================

set -Eeuo pipefail
IFS=$'\n\t'
export LC_ALL=C

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly ROOT
readonly OUT="${ROOT}/tests/out"
readonly MANAGER="zeek-node-test-manager"
readonly NODE="zeek-node-test-bare"
readonly BARE_IMAGE="ubuntu:26.04"
readonly WAZUH_VERSION="4.14.11"
PASS="zeek-node-test-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
readonly PASS

RULES_REPO="${1:-}"
KEEP=0
[[ "${2:-}" == "--keep" ]] && KEEP=1
[[ -n "${RULES_REPO}" && -f "${RULES_REPO}/deploy.sh" ]] || { echo "usage: $0 /path/to/wazuh-ruleset-repo [--keep]" >&2; exit 2; }
RULES_REPO="$(cd -- "${RULES_REPO}" && pwd -P)"
(( EUID == 0 )) || { echo "run as root (it creates a veth pair)" >&2; exit 2; }
DEPLOY="${DEPLOY:-docker}"
[[ "${DEPLOY}" =~ ^(docker|bare)$ ]] || { echo "DEPLOY must be docker or bare" >&2; exit 2; }
readonly DEPLOY

log() { printf '%s [run-tests] %s\n' "$(date -u '+%H:%M:%SZ')" "$*" >&2; }
compose() { docker compose -p zeek-node-test -f "${ROOT}/compose.yaml" -f "${ROOT}/tests/compose.test.yaml" "$@"; }

# The sensor, whichever way it is deployed: zx runs a command where Zeek
# runs, zx_zeek the same as the zeek user, and ax where the agent runs.
if [[ "${DEPLOY}" == bare ]]; then
    zx()      { docker exec -i "${NODE}" "$@"; }
    zx_zeek() { docker exec -i "${NODE}" setpriv --reuid=zeek --regid=zeek --init-groups "$@"; }
    ax()      { docker exec -i "${NODE}" "$@"; }
else
    zx()      { compose exec -T zeek "$@"; }
    zx_zeek() { compose exec -T -u zeek zeek "$@"; }
    ax()      { compose exec -T wazuh-agent "$@"; }
fi

# shellcheck disable=SC2317,SC2329  # called by the EXIT trap
cleanup() {
    (( KEEP )) && { log "--keep: leaving the test containers, volumes and veth pair"; return; }
    compose down -v >/dev/null 2>&1 || true
    docker rm -f "${MANAGER}" "${NODE}" >/dev/null 2>&1 || true
    ip link del zt-cap0 >/dev/null 2>&1 || true
    rm -f "${ROOT}/.env.test" "${ROOT}/secrets/test-registration.pass"
}
# shellcheck disable=SC2317,SC2329  # called by the EXIT trap
stop_pulse() { [[ -z "${PULSE_PID:-}" ]] || kill "${PULSE_PID}" >/dev/null 2>&1 || true; }
trap 'stop_pulse; cleanup' EXIT

mkdir -p "${OUT}"
build_args=()
[[ -n "${BUILD_CA:-}" ]] && build_args=(--secret "id=build_ca,src=${BUILD_CA}")
ICS_PARSERS="${ICS_PARSERS:-yes}"
[[ "${ICS_PARSERS}" =~ ^(yes|no)$ ]] || { echo "ICS_PARSERS must be yes or no" >&2; exit 2; }

# ------------------------------------------------------------------ build --
if [[ "${DEPLOY}" == docker ]]; then
    log "building images"
    docker build -q "${build_args[@]}" --build-arg "ICS_PARSERS=${ICS_PARSERS}" \
        -f "${ROOT}/docker/zeek/Dockerfile" -t ukcd/zeek-node-zeek:9.0 "${ROOT}" >/dev/null
    docker build -q "${build_args[@]}" -f "${ROOT}/docker/wazuh-agent/Dockerfile" -t "ukcd/zeek-node-wazuh-agent:${WAZUH_VERSION}" "${ROOT}" >/dev/null
else
    # ------------------------------------------- a stand-in for Pulse --
    # install.sh enrols the sensor with it, and the sensor reports to it
    # once Zeek runs (tests/sync-tests.sh tests the agent itself).
    readonly PULSE_DIR="${OUT}/pulse" PULSE_PORT=18444 PULSE_CODE="TESTTESTTESTTEST"
    rm -rf -- "${PULSE_DIR}"; mkdir -p "${PULSE_DIR}"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=localhost" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" -keyout "${PULSE_DIR}/key.pem" -out "${PULSE_DIR}/cert.pem" >/dev/null 2>&1 ||
        { echo "cannot make a certificate for the stand-in for Pulse (is openssl installed?)" >&2; exit 2; }
    printf '[{"name":"zeek-node-test","client":"TEST","code_sha256":"%s"}]\n' \
        "$(printf '%s' "${PULSE_CODE}" | sha256sum | cut -d' ' -f1)" > "${PULSE_DIR}/sensors.json"
    python3 -I "${ROOT}/tests/pulse-mock.py" --dir "${PULSE_DIR}" --port "${PULSE_PORT}" \
        --cert "${PULSE_DIR}/cert.pem" --key "${PULSE_DIR}/key.pem" &
    PULSE_PID=$!
    for _ in $(seq 1 50); do [[ -e "${PULSE_DIR}/ready" ]] && break; sleep 0.1; done
    [[ -e "${PULSE_DIR}/ready" ]] || { echo "the stand-in for Pulse did not start" >&2; exit 2; }
fi

# ---------------------------------------------------------------- manager --
log "starting a test Wazuh manager ${WAZUH_VERSION}"
docker rm -f "${MANAGER}" "${NODE}" >/dev/null 2>&1 || true
docker run -d --name "${MANAGER}" -p 127.0.0.1:1514:1514 -p 127.0.0.1:1515:1515 \
    "wazuh/wazuh-manager:${WAZUH_VERSION}" >/dev/null
for _ in $(seq 1 60); do
    docker exec "${MANAGER}" /var/ossec/bin/wazuh-control status 2>/dev/null | grep -q 'wazuh-analysisd is running' && break
    sleep 2
done

log "deploying the ruleset from ${RULES_REPO}"
tar -C "$(dirname "${RULES_REPO}")" --exclude=.git -cf - "$(basename "${RULES_REPO}")" |
    docker exec -i "${MANAGER}" sh -c 'mkdir -p /root/src && tar -C /root/src -xf -'
docker exec -i "${MANAGER}" bash -s "$(basename "${RULES_REPO}")" "${PASS}" <<'EOS'
set -euo pipefail
repo=/root/src/$1
# The manager image lacks flock; the scripts only use it as a lock.
command -v flock >/dev/null || { printf '#!/bin/sh\nexit 0\n' > /usr/bin/flock; chmod 0755 /usr/bin/flock; }
mkdir -p /run/lock
# Test hosts may not allow Wazuh's default descriptor limits.
printf 'analysisd.rlimit_nofile=16384\nremoted.rlimit_nofile=16384\nwazuh_db.rlimit_nofile=16384\n' >> /var/ossec/etc/local_internal_options.conf
"${repo}/tools/declare-lists.sh" --no-restart lists seed-lists >/dev/null
"${repo}/deploy.sh" --no-restart --allow-dirty >/dev/null
# The test capture's domain controller (tests/gen-test-pcap.py), for the
# rules that depend on which hosts are domain controllers.
# Only a ruleset from before site roles moved to the sensor has this list;
# later ones read the role from the record (ZEEK_DOMAIN_CONTROLLERS below).
if [[ -f /var/ossec/etc/lists/zeek-domain-controllers ]]; then
    printf '192.168.10.5:test domain controller\n' >> /var/ossec/etc/lists/zeek-domain-controllers
fi
sed -i '0,/<use_password>no<\/use_password>/s//<use_password>yes<\/use_password>/' /var/ossec/etc/ossec.conf
printf '%s\n' "$2" > /var/ossec/etc/authd.pass
chown root:wazuh /var/ossec/etc/authd.pass; chmod 0640 /var/ossec/etc/authd.pass
# A slow (for example emulated) manager can report a daemon still starting;
# wait for the daemons the test needs instead of trusting the exit status.
/var/ossec/bin/wazuh-control restart >/dev/null 2>&1 || true
for _ in $(seq 1 60); do
    st="$(/var/ossec/bin/wazuh-control status 2>/dev/null || true)"
    if grep -q 'wazuh-analysisd is running' <<< "${st}" && grep -q 'wazuh-remoted is running' <<< "${st}" &&
       grep -q 'wazuh-authd is running' <<< "${st}"; then exit 0; fi
    sleep 5
done
echo "the test manager did not start" >&2
/var/ossec/bin/wazuh-control status >&2 || true
exit 1
EOS

# ------------------------------------------------------------------- node --
log "starting the node on a veth pair"
ip link del zt-cap0 >/dev/null 2>&1 || true
ip link add zt-cap0 type veth peer name zt-cap1
ip link set zt-cap1 up

# The sensor's settings, the same for both deployments but for the ICS
# parsers, which the installation on the host is tested without.
node_ics="${ICS_PARSERS}"
[[ "${DEPLOY}" == bare ]] && node_ics="no"
NODE_SETTINGS="$(cat <<EOF
ZEEK_INTERFACES=zt-cap0
ZEEK_WORKERS_PER_INTERFACE=2
ZEEK_LOCAL_NETS=192.168.10.0/24
ZEEK_SENSOR_NAME=zeek-node-test
ZEEK_CLIENT=TEST
ZEEK_INTEL_SYNC=no
ZEEK_SHIP_REJECTED=yes
ZEEK_ICS=${node_ics}
ZEEK_DHCP_SERVERS=192.168.10.1
ZEEK_DOMAIN_CONTROLLERS=192.168.10.5
ZEEK_ICS_MASTERS=192.168.10.61,192.168.99.0/24
ZEEK_APPROVED_INBOUND_HOSTS=192.168.10.11
ZEEK_OT_NETS=192.168.10.0/24
ZEEK_FIRST_SEEN_LEARN_DAYS=0
WAZUH_MANAGER=127.0.0.1
WAZUH_AGENT_GROUPS=default
EOF
)"
readonly NODE_SETTINGS

if [[ "${DEPLOY}" == docker ]]; then
    install -m 0600 /dev/null "${ROOT}/secrets/test-registration.pass"
    printf '%s\n' "${PASS}" > "${ROOT}/secrets/test-registration.pass"
    printf '%s\n' "${NODE_SETTINGS}" > "${ROOT}/.env.test"
    ZEEK_NODE_ENV_FILE="${ROOT}/.env.test" ZEEK_NODE_SECRET="${ROOT}/secrets/test-registration.pass" \
        compose up -d >/dev/null ||
        { compose logs --tail 40 zeek >&2 || true; log "FAIL: the node did not start (output above)"; exit 1; }
else
    # ------------------------------------------------------ install.sh --
    log "running install.sh in ${BARE_IMAGE}"
    docker run -d --name "${NODE}" --network host --cap-add NET_ADMIN --cap-add NET_RAW \
        "${BARE_IMAGE}" sleep infinity >/dev/null
    zx bash -c 'apt-get update -q >/dev/null && apt-get install -y -q --no-install-recommends ca-certificates >/dev/null'
    if [[ -n "${BUILD_CA:-}" ]]; then
        docker cp "${BUILD_CA}" "${NODE}:/usr/local/share/ca-certificates/test-proxy.crt"
    fi
    # The sensor trusts the stand-in for Pulse as it would trust Pulse's own
    # certificate: through the system's trust store.
    docker cp "${PULSE_DIR}/cert.pem" "${NODE}:/usr/local/share/ca-certificates/pulse-test.crt"
    zx update-ca-certificates >/dev/null 2>&1
    # No systemd in a container: a stand-in systemctl records what install.sh
    # asks for and reports every unit as inactive. dpkg-divert keeps it in
    # place if a package installs systemd.
    # shellcheck disable=SC2016  # expanded inside the container, not here
    zx bash -c 'mkdir -p /run/systemd/system
printf "%s\n" "#!/bin/sh" "echo \"systemctl \$*\" >> /tmp/systemctl.log" "case \"\$1\" in is-active|is-enabled) exit 3 ;; esac" "exit 0" > /usr/local/sbin/systemctl
chmod 0755 /usr/local/sbin/systemctl
dpkg-divert --quiet --local --rename --add /usr/bin/systemctl
ln -sf /usr/local/sbin/systemctl /usr/bin/systemctl'
    tar -C "$(dirname "${ROOT}")" --exclude=.git --exclude=tests/out -cf - "$(basename "${ROOT}")" |
        zx bash -c 'mkdir -p /root/src && tar -C /root/src -xf -'
    SRC="/root/src/$(basename "${ROOT}")"
    readonly SRC

    # The first run installs the example configuration and stops.
    first_rc=0
    zx bash -c "cd ${SRC} && ./install.sh" > "${OUT}/install-first.log" 2>&1 || first_rc=$?
    if (( first_rc != 3 )) || ! zx test -f /etc/zeek-node/zeek-node.conf; then
        tail -n 20 "${OUT}/install-first.log" >&2
        log "FAIL: the first run of install.sh did not install the example configuration and stop (exit ${first_rc})"; exit 1
    fi
    printf '%s\n' "${NODE_SETTINGS}" | zx bash -c 'cat > /etc/zeek-node/zeek-node.conf'
    printf '%s\n' "${PASS}" | zx bash -c 'umask 077; cat > /etc/zeek-node/wazuh-registration.pass'
    printf '%s\n' "${PULSE_CODE}" | zx bash -c 'umask 077; cat > /root/pulse-code'
    zx bash -c "cd ${SRC} && ./install.sh --no-start --pulse-url https://localhost:${PULSE_PORT} --pulse-code-file /root/pulse-code" \
        > "${OUT}/install.log" 2>&1 || { tail -n 30 "${OUT}/install.log" >&2; log "FAIL: install.sh"; exit 1; }
    log "install.sh completed ($(grep -c '\[install\]' "${OUT}/install.log") steps logged)"

    # ---------------------------------------------- the units, by hand --
    log "starting Zeek and the agent as the units would"
    zx bash <<'EOS' || { log "FAIL: Zeek did not start (output above)"; exit 1; }
set -euo pipefail
as_zeek() { setpriv --reuid=zeek --regid=zeek --init-groups "$@"; }
/opt/zeek-node/bin/zeek-node-nic-tune                           # zeek-nic-tune.service
/opt/zeek-node/bin/zeek-node-configure                          # zeek.service ExecStartPre (+)
cd /                                                            # zeek.service ExecStart, as zeek with ambient caps
setpriv --reuid=zeek --regid=zeek --init-groups --inh-caps=+net_raw,+net_admin \
        --ambient-caps=+net_raw,+net_admin /opt/zeek/bin/zeekctl deploy > /tmp/deploy.log 2>&1 ||
    { tail -n 20 /tmp/deploy.log >&2; exit 1; }
as_zeek /opt/zeek-node/bin/zeek-node-touch-logs                 # ExecStartPost
as_zeek /opt/zeek-node/bin/zeek-node-health || true             # ExecStartPost
EOS
    zx /var/ossec/bin/wazuh-control start >/dev/null            # wazuh-agent.service
fi

for _ in $(seq 1 60); do
    ax grep -q "^status='connected'" /var/ossec/var/run/wazuh-agentd.state 2>/dev/null && break
    sleep 5
done
if ! ax grep -q "^status='connected'" /var/ossec/var/run/wazuh-agentd.state; then
    if [[ "${DEPLOY}" == docker ]]; then compose logs --tail 50 >&2; else zx tail -n 20 /var/ossec/logs/ossec.log >&2; fi
    log "FAIL: the agent did not connect"; exit 1
fi
log "agent connected"

for _ in $(seq 1 60); do
    zx /opt/zeek-node/bin/zeek-node-health --status >/dev/null 2>&1 && break
    sleep 5
done

log "seeding intel files from ${RULES_REPO}/lists"
tar -C "${RULES_REPO}" -cf - lists | zx_zeek tar -C /tmp -xf -
zx_zeek /opt/zeek-node/bin/zeek-node-intel-sync --source /tmp/lists
sleep 10

# ----------------------------------------------------------------- traffic --
log "replaying the test capture"
python3 -I "${ROOT}/tests/gen-test-pcap.py" "${OUT}/test.pcap"
tcpreplay -q -i zt-cap1 --mbps 5 "${OUT}/test.pcap" >/dev/null
EXPECTED=(
    132704 "rejected connections from one source (blog rule, now per source)"
    150000 "internet host reached an administrative service"
    150001 "internal host used SMB towards the internet"
    150004 "cleartext service"
    150011 "NXDOMAIN burst (DGA)"
    150012 "long DNS name"
    150020 "Log4Shell in URL"
    150021 "Log4Shell in User-Agent"
    150022 "executable fetched by IP address"
    150030 "DNS over HTTPS"
    150041 "executable download"
    150051 "UKCD::Port_Scan notice"
    150065 "UKCD::DNS_Tunnelling notice"
    150077 "intel: connection to a listed address"
    150078 "intel: listed domain looked up"
    150079 "intel: listed attacker connected in"
    150085 "cleartext FTP login"
    150088 "default SNMP community"
    150090 "RDP session"
    150005 "SSH to the internet on port 443 (tunnel)"
    150026 "web attack tool from the internet"
    150027 "web attack tool from an internal host"
    150028 "certutil download"
    150044 "executable disguised as a PDF"
    150071 "remote access tool (AnyDesk)"
    150072 "tunnelling service (ngrok)"
    150073 "file-sharing site (MEGA)"
    150074 "cryptocurrency mining pool sign-in"
    150094 "RDP password guessing"
    150110 "DCSync from a host that is not a domain controller"
    150111 "service created over RPC"
    150112 "scheduled task registered over RPC"
    150113 "registry hive saved over remote registry"
    150114 "WMI method executed remotely"
    150121 "Kerberoasting: RC4 service tickets"
    150123 "Kerberos password guessing or spraying"
    150125 "Kerberos account name guessing"
    150126 "Kerberos sign-in to a locked-out account"
    150130 "coerced authentication (PetitPotam)"
    150131 "coerced authentication (ShadowCoerce)"
    150132 "coerced authentication of a domain controller (PrinterBug)"
    150133 "printer driver installed over RPC (PrintNightmare)"
    150135 "Zerologon: burst of Netlogon authentications"
    150136 "LDAP password in clear"
    150137 "SMB version 1 accepted"
    150138 "rogue DHCP server"
    150200 "ICS: Modbus write from the internet"
    150201 "ICS: Modbus write to the internet"
    150208 "ICS: device identification by an unapproved host"
    150213 "ICS: Modbus write by an unapproved host"
    150218 "ICS: DNP3 direct operate by an unapproved host"
    150223 "ICS: Modbus listen-only and DNP3 cold restart by an unapproved host"
    150242 "ICS: MQTT broker refused a sign-in"
    150255 "ICS: DNP3 outstation reports a restart"
    150139 "first sighting: new device on the plant network"
    150140 "first sighting: new pair of hosts on an industrial service"
    150141 "first sighting: first write between two hosts"
    150142 "first sighting: first restart between two hosts"
)
# Zeek raises the scan and tunnelling notices when its 5-minute counting
# interval ends, so wait up to 8 minutes for every expected alert.
log "waiting for the alerts (up to 8 minutes)"
for _ in $(seq 1 48); do
    sleep 10
    docker exec "${MANAGER}" cat /var/ossec/logs/alerts/alerts.json > "${OUT}/alerts.json"
    missing=0
    for ((i = 0; i < ${#EXPECTED[@]}; i += 2)); do
        grep -q "\"id\":\"${EXPECTED[i]}\"" "${OUT}/alerts.json" || { missing=1; break; }
    done
    (( missing == 0 )) && break
done

# ------------------------------------------------------------------ check --
fail=0
for ((i = 0; i < ${#EXPECTED[@]}; i += 2)); do
    id="${EXPECTED[i]}"
    if grep -q "\"id\":\"${id}\"" "${OUT}/alerts.json"; then
        printf '  PASS %s %s\n' "${id}" "${EXPECTED[i + 1]}"
    else
        printf '  FAIL %s %s\n' "${id}" "${EXPECTED[i + 1]}"; fail=1
    fi
done

if grep -q '"id":"13270[1367]"' "${OUT}/alerts.json" &&
   python3 -c 'import json,sys
for l in open(sys.argv[1]):
    a=json.loads(l)
    if a["rule"]["id"] in ("132701","132703","132706","132707") and a["rule"]["level"]>=3: sys.exit(0)
sys.exit(1)' "${OUT}/alerts.json"; then
    printf '  FAIL bulk blog rules (132701/132703/132706/132707) raised stored alerts\n'; fail=1
fi

# The first-seen command, against the database Zeek is using. The tests are
# strings that fs_check evaluates, so their expansions are meant to be late.
# shellcheck disable=SC2317,SC2329
fs() { zx /opt/zeek-node/bin/zeek-node-first-seen "$@"; }
fs_check() {   # $1 = description, $2 = a test that must succeed
    if eval "$2" >/dev/null 2>&1; then printf '  PASS %-16s %s\n' "first-seen" "$1"
    else printf '  FAIL %-16s %s\n' "first-seen" "$1"; fail=1; fi
}
# shellcheck disable=SC2016
fs_check "status reports what is known" 'grep -q "known    : [1-9]" <<< "$(fs status)"'
# shellcheck disable=SC2016
fs_check "list shows a device Zeek recorded" 'grep -q "^device 192.168.10.20 " <<< "$(fs list device)"'
# shellcheck disable=SC2016
fs_check "approve records an entry" 'grep -q "^approved" <<< "$(fs approve peer 502/tcp 192.168.10.250 192.168.10.20)" && grep -q "^peer 502/tcp 192.168.10.250 192.168.10.20 " <<< "$(fs list peer)"'
# shellcheck disable=SC2016
fs_check "forget removes it" 'grep -q "^forgot" <<< "$(fs forget --host 192.168.10.250)" && ! grep -q "192.168.10.250" <<< "$(fs list)"'
# shellcheck disable=SC2016
fs_check "the database still belongs to zeek" '[[ -z "$(zx sh -c "find /var/lib/zeek-node/state ! -user zeek")" ]]'

# Site roles: the sensor marks each record the rules grade with the role its
# own settings give the hosts. Checked in Zeek's own logs: log, then every
# text one record must hold.
role_check() {   # $1 = description, $2 = log, rest = texts that one line must all contain
    # Zeek moves its logs out of "current" on the hour, so a test that runs
    # across the hour finds the records in the day's archive instead.
    local what="$1" file="${2%.log}"; shift 2
    # shellcheck disable=SC2016  # expanded inside the container
    if zx sh -c 'n=$1; shift
                   out=$( { zcat -f /opt/zeek/logs/2*/"$n".*.log.gz 2>/dev/null; cat "/opt/zeek/logs/current/$n.log" 2>/dev/null; } ) || true
                   for t in "$@"; do out=$(printf "%s\n" "$out" | grep -F -- "$t") || exit 1; done' sh "${file}" "$@" 2>/dev/null; then
        printf '  PASS %-16s %s\n' "site roles" "${what}"
    else
        printf '  FAIL %-16s %s\n' "site roles" "${what}"; fail=1
    fi
}
role_check "a write by the HMI is marked as a master's" ics_wazuh.log '"ics_src":"192.168.10.61"' '"ics_src_role":"master"'
role_check "a write by another host is marked as no role" ics_wazuh.log '"ics_src":"192.168.10.60"' '"ics_src_role":"none"'
role_check "a call to the domain controller is marked" dce_rpc_wazuh.log '"id.resp_h":"192.168.10.5"' '"orig_dc":"no"' '"resp_dc":"yes"'
role_check "a call to another server is marked" dce_rpc_wazuh.log '"id.resp_h":"192.168.10.10"' '"resp_dc":"no"'
role_check "inbound administration of the bastion is marked approved" conn_wazuh.log '"id.resp_h":"192.168.10.11"' '"resp_approved":"yes"'
role_check "inbound administration of another host is marked not approved" conn_wazuh.log '"ukcd_reason":"inbound_admin_service"' '"resp_approved":"no"'

# The health record names the release.
want_version="$(cat "${ROOT}/VERSION")"
if zx /opt/zeek-node/bin/zeek-node-health --status 2>/dev/null | grep -qF "\"version\":\"${want_version}\""; then
    printf '  PASS %-16s %s\n' "health" "the record carries version ${want_version}"
else
    printf '  FAIL %-16s %s\n' "health" "the record carries version ${want_version}"; fail=1
fi
# Zeek's own ports (its control port and, in a cluster, the ports its
# processes use between themselves) must be on the loopback address only.
# They are found by number, 27750 to 27799 and the metrics ports 9990 to
# 9999, because a container may not ask which process owns a socket.
zeek_listeners="$(zx ss -H -ltn 2>/dev/null | awk '{print $4}' | grep -E ':(277[5-9][0-9]|999[0-9])$' || true)"
if [[ -n "${zeek_listeners}" ]] && ! grep -qv -E '^(127\.0\.0\.1|\[::1\]):' <<< "${zeek_listeners}"; then
    printf '  PASS %-16s %s\n' "listening" "Zeek listens on the loopback address only ($(wc -l <<< "${zeek_listeners}") ports)"
else
    printf '  FAIL %-16s %s\n' "listening" "Zeek listens beyond the loopback address, or its ports could not be listed:"
    printf '       %s\n' "${zeek_listeners:-(none found)}" | sort -u
    fail=1
fi

health_now="$(zx /opt/zeek-node/bin/zeek-node-health --status 2>/dev/null || true)"
if [[ "${DEPLOY}" == docker ]]; then
    # In Docker the sensor cannot see the host: it says nothing about the
    # host's operating system updates, and is not degraded for want of them.
    if grep -qF '"health":"ok"' <<< "${health_now}" && ! grep -q 'os_updates\|reboot_required' <<< "${health_now}"; then
        printf '  PASS %-16s %s\n' "health" "the container reports nothing about the host's updates"
    else
        printf '  FAIL %-16s %s\n' "health" "the container reports nothing about the host's updates"; fail=1
    fi
else
    # What install.sh left on the host. The tests are strings that bare_check
    # evaluates, so their expansions are meant to be late.
    bare_check() {   # $1 = group, $2 = description, $3 = a test that must succeed
        if eval "$3" >/dev/null 2>&1; then printf '  PASS %-16s %s\n' "$1" "$2"
        else printf '  FAIL %-16s %s\n' "$1" "$2"; fail=1; fi
    }
    # shellcheck disable=SC2016
    bare_check "install" "the release installed is ${want_version}, and it replaced nothing" \
        '[[ "$(zx cat /opt/zeek-node/VERSION)" == "${want_version}" ]] && grep -q "installing zeek-node ${want_version} (replacing nothing)" "${OUT}/install.log"'
    # shellcheck disable=SC2016
    bare_check "install" "the container entrypoints are not installed on a host" \
        '! zx test -e /opt/zeek-node/bin/zeek-node-run && ! zx test -e /opt/zeek-node/bin/zeek-node-supervise'
    # shellcheck disable=SC2016
    bare_check "install" "the configuration is root's and readable by zeek; the password by root alone" \
        '[[ "$(zx stat -c "%a %U:%G" /etc/zeek-node/zeek-node.conf)" == "640 root:zeek" && "$(zx stat -c "%a %U:%G" /etc/zeek-node/wazuh-registration.pass)" == "600 root:root" ]]'
    # shellcheck disable=SC2016
    bare_check "install" "the agent is at the pinned version and held there" \
        '[[ "$(zx dpkg-query -W -f "\${Version}" wazuh-agent)" == "${WAZUH_VERSION}-1" ]] && zx apt-mark showhold | grep -qx wazuh-agent'
    # shellcheck disable=SC2016
    bare_check "install" "the units are installed and the right ones enabled" \
        'zx test -f /etc/systemd/system/zeek.service && zx test -f /etc/systemd/system/wazuh-agent.service.d/zeek-node.conf &&
         zx grep -qx "systemctl enable zeek-nic-tune.service zeek.service wazuh-agent.service zeek-health.timer" /tmp/systemctl.log &&
         zx grep -qx "systemctl disable --now zeek-intel-sync.timer" /tmp/systemctl.log &&
         zx grep -qx "systemctl enable --now zeek-sync.timer" /tmp/systemctl.log'
    # shellcheck disable=SC2016
    bare_check "install" "--no-start started nothing" '! zx grep -q "^systemctl \(re\)\?start " /tmp/systemctl.log'

    # Automatic operating system updates, as install.sh set them up from the
    # default settings (tests/os-updates-tests.sh tests every setting).
    # shellcheck disable=SC2016
    bare_check "os-updates" "install.sh set up daily updates, with no restart" \
        'c="$(zx apt-config dump)" && grep -qxF "APT::Periodic::Unattended-Upgrade \"1\";" <<< "$c" && grep -qxF "Unattended-Upgrade::Automatic-Reboot \"false\";" <<< "$c" &&
         grep -q "automatic updates are on; the sensor never restarts itself" "${OUT}/install.log"'
    # shellcheck disable=SC2016
    bare_check "os-updates" "the health record says so, and the sensor is ok" \
        'grep -qF "\"health\":\"ok\"" <<< "${health_now}" && grep -qF "\"os_updates\":\"on\",\"reboot_required\":\"no\"" <<< "${health_now}"'

    # The report to Pulse: enrolled by install.sh, sent as the timer would
    # send it, and read here from what the stand-in received.
    zx /opt/zeek-node/bin/zeek-node-sync checkin --now > "${OUT}/sync.log" 2>&1 || true
    pulse_check() {   # $1 = description, $2 = a Python expression over d, the sensor's record at the stand-in
        if python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1]))[0]; sys.exit(0 if eval(sys.argv[2], {"d": d}) else 1)' \
                "${PULSE_DIR}/sensors.json" "$2" 2>/dev/null; then
            printf '  PASS %-16s %s\n' "pulse" "$1"
        else
            printf '  FAIL %-16s %s\n' "pulse" "$1"; fail=1
        fi
    }
    pulse_check "install.sh enrolled the sensor" 'd.get("status") == "active" and d["software"]["edition"] == "node"'
    pulse_check "enrolment reported the site's settings" 'd["settings"]["ZEEK_DOMAIN_CONTROLLERS"] == ["192.168.10.5"] and d["settings"]["ZEEK_LOCAL_NETS"] == ["192.168.10.0/24"]'
    pulse_check "the report carries the sensor's health" 'd["last_checkin"]["health"]["health"] == "ok" and d["last_checkin"]["health"]["os_updates"] == "on"'
    pulse_check "the report carries the release and Zeek version" "d[\"last_checkin\"][\"software\"][\"version\"] == \"${want_version}\" and d[\"last_checkin\"][\"software\"][\"zeek\"].startswith(\"9.\")"
    pulse_check "the report names the capture interface" 'd["last_checkin"]["capture"]["interfaces"] == ["zt-cap0"]'
    # shellcheck disable=SC2016
    bare_check "pulse" "the key belongs to zeek-sync alone and the used code is gone" \
        '[[ "$(zx stat -c "%a %U" /var/lib/zeek-node/sync/key.pem)" == "400 zeek-sync" ]] && ! zx test -e /root/pulse-code'

    # uninstall.sh, last: it removes the sensor's own files and settings and
    # keeps Zeek, the agent, the configuration and the logs.
    zx bash -c "cd ${SRC} && ./uninstall.sh" > "${OUT}/uninstall.log" 2>&1 || true
    # shellcheck disable=SC2016
    bare_check "uninstall" "the sensor's scripts, units and apt settings are gone" \
        '! zx test -e /opt/zeek-node && ! zx test -e /etc/systemd/system/zeek.service && ! zx test -e /etc/apt/apt.conf.d/99zeek-node-auto-upgrades && ! zx test -e /opt/zeek/share/zeek/site/ukcd'
    # shellcheck disable=SC2016
    bare_check "uninstall" "Zeek, the agent, the configuration and the logs are kept" \
        'zx test -x /opt/zeek/bin/zeek && zx test -x /var/ossec/bin/wazuh-control && zx test -f /etc/zeek-node/zeek-node.conf && zx test -s /opt/zeek/logs/zeek_health.log'
fi

# On failure, show what Zeek wrote and what the agent reported, so a
# failure in CI can be traced to the stage that lost the record.
diagnose() {
    if [[ "${DEPLOY}" == bare ]]; then
        log "diagnostics: the end of install.sh's output, and the report to Pulse"
        tail -n 15 "${OUT}/install.log" >&2 2>/dev/null || true
        cat "${OUT}/sync.log" >&2 2>/dev/null || true
    fi
    log "diagnostics: notices Zeek wrote, by type"
    zx sh -c 'grep -ho "\"note\":\"[^\"]*\"" /opt/zeek/logs/current/notice.log | sort | uniq -c' >&2 || true
    log "diagnostics: dhcp.log"
    zx sh -c 'tail -n 5 /opt/zeek/logs/current/dhcp.log 2>/dev/null || echo "(no dhcp.log)"' >&2 || true
    log "diagnostics: DHCP connections, weird.log and capture loss"
    zx sh -c 'grep -hE "\"id\.(orig|resp)_p\":6[78]," /opt/zeek/logs/current/conn.log | tail -n 6; tail -n 8 /opt/zeek/logs/current/weird.log 2>/dev/null; tail -n 2 /opt/zeek/logs/current/capture_loss.log 2>/dev/null' >&2 || true
    log "diagnostics: Zeek reporter.log"
    zx sh -c 'tail -n 10 /opt/zeek/logs/current/reporter.log 2>/dev/null' >&2 || true
    log "diagnostics: agent warnings and errors"
    ax sh -c 'grep -E "WARNING|ERROR|queue is full" /var/ossec/logs/ossec.log | tail -n 15' >&2 || true
}
(( fail == 0 )) || diagnose

if (( fail == 0 )); then log "all checks passed"; else log "some checks FAILED; alerts are in ${OUT}/alerts.json"; fi
exit "${fail}"
