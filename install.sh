#!/usr/bin/env bash
# =============================================================================
#  UK Cyber Defence - Zeek node: bare-metal installer
# -----------------------------------------------------------------------------
#  Repository : UK-Cyber-Defence/wazuh-zeek-node
#  Target     : Ubuntu 26.04 LTS (amd64 or arm64), run as root
#
#  Usage      : sudo ./install.sh [options]
#
#    --config FILE          node configuration (default /etc/zeek-node/zeek-node.conf).
#                           If it does not exist, the example is installed there and
#                           the script stops so it can be edited.
#    --zeek-series X.Y      Zeek release series (default 9.0, the current LTS)
#    --wazuh-version V      Wazuh agent package version (default 4.14.11-1); never
#                           newer than the managers
#    --firewall CIDR        also enable UFW: deny all inbound except SSH from CIDR
#                           (the management network); nothing else is opened
#    --no-start             install and configure, but do not start anything
#    --pulse-url URL        enrol the sensor with the Pulse portal at this address
#                           (https://host), so that it reports its health and
#                           versions there. Needs --pulse-code-file.
#    --pulse-code-file FILE a file holding the one-time enrolment code Pulse
#                           issued for this sensor; it is deleted once used
#    -h, --help             show this help
#
#  Re-running the script upgrades the node's own files and re-applies the
#  configuration; it never overwrites the configuration file or the
#  registration password.
#
#  What it does
#    1. checks the host (Ubuntu 26.04, systemd, root)
#    2. adds the Zeek (openSUSE Build Service) and Wazuh apt repositories,
#       each signed by a key whose fingerprint is pinned here
#    3. installs Zeek and zeekctl for the series, and the Wazuh agent at the
#       pinned version, held so unattended upgrades cannot move it
#    4. creates the zeek user and installs the sensor scripts and units
#    5. with ZEEK_ICS=yes, installs the Zeek development packages and builds
#       the pinned CISA ICSNPP parsers (zeek-node-ics-install)
#    6. validates the configuration, writes the Zeek and agent configuration
#    7. with OS_AUTO_UPDATES=yes (the default), sets the operating system to
#       install its security updates every day, never touching Zeek or the
#       agent; it restarts by itself only if OS_AUTO_REBOOT gives a time
#    8. starts Zeek, then the agent, and enables the health and intel timers
# =============================================================================

set -Eeuo pipefail
IFS=$'\n\t'
umask 022
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin DEBIAN_FRONTEND=noninteractive

SRC_DIR="$(cd -- "$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")" && pwd -P)"
readonly SRC_DIR
readonly NODE_PREFIX="/opt/zeek-node"
readonly ZEEK_PREFIX="/opt/zeek"
readonly NODE_STATE_DIR="/var/lib/zeek-node"
readonly CONFIG_DIR="/etc/zeek-node"
readonly LOG_FILE="/var/log/zeek-node-install.log"

readonly ZEEK_REPO_BASE="https://download.opensuse.org/repositories/security:/zeek/xUbuntu_26.04"
readonly ZEEK_KEY_FINGERPRINT="F9FA0223B56B116C363737EF5DA57BDD6DD785CA"
readonly WAZUH_REPO="https://packages.wazuh.com/4.x/apt/"
readonly WAZUH_KEY_URL="https://packages.wazuh.com/key/GPG-KEY-WAZUH"
readonly WAZUH_KEY_FINGERPRINT="0DCFCA5547B19D2A6099506096B3EE5F29111145"

CONFIG_FILE="${CONFIG_DIR}/zeek-node.conf"
ZEEK_SERIES="9.0"
WAZUH_VERSION="4.14.11-1"
FIREWALL_CIDR=""
PULSE_URL=""
PULSE_CODE_FILE=""
START=1

ts()  { date -u '+%Y-%m-%dT%H:%M:%SZ'; }
log() { printf '%s [install] %s\n' "$(ts)" "$*" | tee -a "${LOG_FILE}" >&2; }
die() { log "ERROR: $*"; exit 1; }
trap 'die "failed at line ${LINENO}"' ERR

usage() { sed -n '2,44p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

while (( $# )); do
    case "$1" in
        --config)        CONFIG_FILE="${2:?}"; shift ;;
        --zeek-series)   ZEEK_SERIES="${2:?}"; shift ;;
        --wazuh-version) WAZUH_VERSION="${2:?}"; shift ;;
        --firewall)      FIREWALL_CIDR="${2:?}"; shift ;;
        --no-start)      START=0 ;;
        --pulse-url)     PULSE_URL="${2:?}"; shift ;;
        --pulse-code-file) PULSE_CODE_FILE="${2:?}"; shift ;;
        -h|--help)       usage 0 ;;
        *)               printf 'Unknown option: %s\n' "$1" >&2; usage 2 ;;
    esac
    shift
done

[[ "${ZEEK_SERIES}" =~ ^[0-9]+\.[0-9]+$ ]] || die "--zeek-series must look like 9.0"
[[ "${WAZUH_VERSION}" =~ ^4\.[0-9]+\.[0-9]+-[0-9]+$ ]] || die "--wazuh-version must look like 4.14.11-1"
[[ -z "${FIREWALL_CIDR}" || "${FIREWALL_CIDR}" =~ ^[0-9a-fA-F.:]+/[0-9]{1,3}$ ]] || die "--firewall needs a CIDR, for example 10.20.0.0/24"

# ---------------------------------------------------------------- checks --
[[ -z "${PULSE_URL}${PULSE_CODE_FILE}" || ( -n "${PULSE_URL}" && -f "${PULSE_CODE_FILE}" ) ]] ||
    die "--pulse-url and --pulse-code-file go together, and the code file must exist"
[[ -z "${PULSE_URL}" || "${PULSE_URL}" =~ ^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$ ]] || die "--pulse-url must be https://host or https://host:port"
[[ -z "${PULSE_CODE_FILE}" ]] || PULSE_CODE_FILE="$(readlink -f -- "${PULSE_CODE_FILE}")"

preflight() {
    (( EUID == 0 )) || { echo "Run as root: sudo $0" >&2; exit 1; }
    touch "${LOG_FILE}"; chmod 0640 "${LOG_FILE}"
    # shellcheck source=/dev/null
    . /etc/os-release
    [[ "${ID:-}" == ubuntu && "${VERSION_ID:-}" == 26.04 ]] || die "this installer supports Ubuntu 26.04 LTS only (found ${PRETTY_NAME:-unknown})"
    [[ -d /run/systemd/system ]] || die "systemd is not running"
    case "$(dpkg --print-architecture)" in amd64|arm64) ;; *) die "unsupported architecture" ;; esac
    [[ -f "${SRC_DIR}/lib/common.sh" && -d "${SRC_DIR}/zeek/site/ukcd" && -x "${SRC_DIR}/tools/pinned-key.sh" ]] || die "run from a complete clone of the repository"
}

# --------------------------------------------------------------- config --
ensure_config() {
    install -d -m 0750 -o root -g root "${CONFIG_DIR}"
    if [[ ! -f "${CONFIG_FILE}" ]]; then
        install -m 0640 -o root -g root "${SRC_DIR}/config/zeek-node.conf.example" "${CONFIG_FILE}"
        log "installed an example configuration at ${CONFIG_FILE}"
        log "edit it (at least ZEEK_INTERFACES, ZEEK_LOCAL_NETS, WAZUH_MANAGER), put the Wazuh"
        log "registration password in ${CONFIG_DIR}/wazuh-registration.pass (mode 0600),"
        log "then run this script again"
        exit 3
    fi
    [[ "$(stat -c '%u' "${CONFIG_FILE}")" == 0 ]] || die "${CONFIG_FILE} must be owned by root"
    chmod go-w,o-rwx "${CONFIG_FILE}"
}

# ------------------------------------------------------------ packages --
fetch_key() {   # $1 = URL, $2 = fingerprint, $3 = keyring path
    local tmp
    tmp="$(mktemp -d)"
    curl -fsS --proto '=https' --tlsv1.2 --max-time 60 -o "${tmp}/key.asc" "$1"
    # Exactly one key, with the pinned fingerprint: a file that also carried
    # another key would otherwise have that key trusted too.
    "${SRC_DIR}/tools/pinned-key.sh" "${tmp}/key.asc" "$2" "${tmp}/key.gpg" 2>&1 | tee -a "${LOG_FILE}" >&2 ||
        { rm -rf "${tmp}"; die "the signing key downloaded from $1 was refused"; }
    install -m 0644 -o root -g root "${tmp}/key.gpg" "$3"
    rm -rf "${tmp}"
}

install_packages() {
    log "installing base packages"
    apt-get update -q
    apt-get install -y -q --no-install-recommends ca-certificates curl gpg ethtool iproute2 procps python3 logrotate openssl

    log "adding the Zeek and Wazuh repositories (keys checked against pinned fingerprints)"
    fetch_key "${ZEEK_REPO_BASE}/Release.key" "${ZEEK_KEY_FINGERPRINT}" /usr/share/keyrings/zeek.gpg
    fetch_key "${WAZUH_KEY_URL}" "${WAZUH_KEY_FINGERPRINT}" /usr/share/keyrings/wazuh.gpg
    printf 'deb [signed-by=/usr/share/keyrings/zeek.gpg] %s/ /\n' "${ZEEK_REPO_BASE}" > /etc/apt/sources.list.d/zeek.list
    printf 'deb [signed-by=/usr/share/keyrings/wazuh.gpg] %s stable main\n' "${WAZUH_REPO}" > /etc/apt/sources.list.d/wazuh.list
    # Only the Wazuh agent may come from the Wazuh repository.
    cat > /etc/apt/preferences.d/zeek-node-wazuh <<EOF
Package: *
Pin: origin packages.wazuh.com
Pin-Priority: -1

Package: wazuh-agent
Pin: origin packages.wazuh.com
Pin-Priority: 500
EOF
    apt-get update -q

    log "installing Zeek ${ZEEK_SERIES} and the Wazuh agent ${WAZUH_VERSION}"
    apt-mark unhold wazuh-agent >/dev/null 2>&1 || true
    # The agent package must not configure itself from the environment.
    env -u WAZUH_MANAGER -u WAZUH_REGISTRATION_SERVER -u WAZUH_REGISTRATION_PASSWORD \
        apt-get install -y -q --no-install-recommends \
            "zeek-${ZEEK_SERIES}-core" "zeekctl-${ZEEK_SERIES}" "wazuh-agent=${WAZUH_VERSION}"
    apt-mark hold wazuh-agent >/dev/null
    "${ZEEK_PREFIX}/bin/zeek" --version | tee -a "${LOG_FILE}" >&2
}

# --------------------------------------------------------------- files --
install_files() {
    local was="nothing" version=""
    IFS= read -r version < "${SRC_DIR}/VERSION" || true
    [[ "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]{1,24})?$ ]] || die "the VERSION file does not hold a version number"
    if [[ -r "${NODE_PREFIX}/VERSION" ]]; then IFS= read -r was < "${NODE_PREFIX}/VERSION" || true
    elif [[ -d "${NODE_PREFIX}/bin" ]]; then was="an unversioned installation"; fi
    log "installing zeek-node ${version} (replacing ${was:-nothing})"
    getent group zeek >/dev/null || groupadd --system zeek
    if ! getent passwd zeek >/dev/null; then
        useradd --system --gid zeek --home-dir "${ZEEK_PREFIX}" --no-create-home --shell /usr/sbin/nologin zeek
    fi

    # zeek-sync sends the sensor's reports to Pulse. It is in the zeek group
    # so that it can read Zeek's health record and logs; it owns nothing but
    # its own state directory, which holds the sensor's signing key.
    getent group zeek-sync >/dev/null || groupadd --system zeek-sync
    if ! getent passwd zeek-sync >/dev/null; then
        useradd --system --gid zeek-sync --groups zeek --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin zeek-sync
    fi
    install -d -m 0750 -o root -g zeek "${NODE_STATE_DIR}"
    install -d -m 0700 -o zeek-sync -g zeek-sync "${NODE_STATE_DIR}/sync"

    install -d -m 0755 -o root -g root "${NODE_PREFIX}" "${NODE_PREFIX}/bin" "${NODE_PREFIX}/lib"
    install -m 0755 -o root -g root "${SRC_DIR}"/bin/zeek-node-* "${SRC_DIR}"/bin/wazuh-agent-configure "${NODE_PREFIX}/bin/"
    install -m 0644 -o root -g root "${SRC_DIR}/VERSION" "${NODE_PREFIX}/VERSION"
    install -m 0644 -o root -g root "${SRC_DIR}/lib/common.sh" "${SRC_DIR}/lib/intel-lists.conf" \
        "${SRC_DIR}/lib/ics-packages.conf" "${SRC_DIR}/lib/managed-settings.conf" "${NODE_PREFIX}/lib/"
    rm -f "${NODE_PREFIX}/bin/zeek-node-run" "${NODE_PREFIX}/bin/zeek-node-supervise"   # container only

    install -d -m 0755 -o root -g root "${ZEEK_PREFIX}/share/zeek/site/ukcd"
    install -m 0644 -o root -g root "${SRC_DIR}"/zeek/site/ukcd/*.zeek "${SRC_DIR}"/zeek/site/ukcd/*.sig \
        "${ZEEK_PREFIX}/share/zeek/site/ukcd/"
    install -m 0644 -o root -g root "${SRC_DIR}/zeek/site/ukcd-local.zeek" "${ZEEK_PREFIX}/share/zeek/site/"

    install -d -m 0750 -o zeek -g zeek "${ZEEK_PREFIX}/logs" "${ZEEK_PREFIX}/spool"
    chown -R zeek:zeek "${ZEEK_PREFIX}/logs" "${ZEEK_PREFIX}/spool"
    install -d -m 0750 -o root -g zeek "${ZEEK_PREFIX}/etc"

    local u
    for u in zeek-nic-tune.service zeek.service zeek-health.service zeek-health.timer \
             zeek-recover.service zeek-intel-sync.service zeek-intel-sync.timer \
             zeek-sync.service zeek-sync.timer; do
        install -m 0644 -o root -g root "${SRC_DIR}/systemd/${u}" "/etc/systemd/system/${u}"
    done
    install -d -m 0755 /etc/systemd/system/wazuh-agent.service.d
    install -m 0644 "${SRC_DIR}/systemd/wazuh-agent-zeek-node.conf" /etc/systemd/system/wazuh-agent.service.d/zeek-node.conf
    install -m 0644 "${SRC_DIR}/systemd/zeek-node.logrotate" /etc/logrotate.d/zeek-node
    systemctl daemon-reload
}

# ------------------------------------------------------------ ICS parsers --
install_ics() {
    grep -Eq '^ZEEK_ICS=("|'\'')?yes' "${CONFIG_FILE}" || return 0
    log "ZEEK_ICS=yes: installing the Zeek development packages and building the ICS parsers"
    apt-get install -y -q --no-install-recommends \
        "zeek-${ZEEK_SERIES}-core-dev" "zeek-${ZEEK_SERIES}-spicy-dev" "zeek-${ZEEK_SERIES}-zkg" \
        cmake make g++ git libpcap-dev libssl-dev zlib1g-dev
    "${NODE_PREFIX}/bin/zeek-node-ics-install" 2>&1 | tee -a "${LOG_FILE}" >&2
}

# ------------------------------------------------------------ firewall --
configure_firewall() {
    [[ -n "${FIREWALL_CIDR}" ]] || return 0
    log "enabling UFW: inbound denied except SSH from ${FIREWALL_CIDR}"
    apt-get install -y -q --no-install-recommends ufw
    ufw default deny incoming >/dev/null
    ufw default allow outgoing >/dev/null
    ufw allow from "${FIREWALL_CIDR}" to any port 22 proto tcp comment 'zeek-node management' >/dev/null
    ufw --force enable >/dev/null
    ufw status verbose | tee -a "${LOG_FILE}" >&2
}

# ----------------------------------------------------------- configure --
configure() {
    local pass
    pass="$(awk -F= '/^WAZUH_REGISTRATION_PASSWORD_FILE=/{print $2}' "${CONFIG_FILE}" | tr -d "\"'")"
    pass="${pass:-${CONFIG_DIR}/wazuh-registration.pass}"
    [[ -s "${pass}" ]] || die "the Wazuh registration password file ${pass} is missing or empty"
    chown root:root "${pass}"; chmod 0600 "${pass}"

    # The zeek user's scripts read the configuration (it holds no secrets);
    # the registration password stays readable by root only.
    chgrp zeek "${CONFIG_DIR}" "${CONFIG_FILE}"
    chmod 0750 "${CONFIG_DIR}"; chmod 0640 "${CONFIG_FILE}"

    log "validating the configuration"
    ZEEK_NODE_CONFIG="${CONFIG_FILE}" "${NODE_PREFIX}/bin/zeek-node-configure" --check
    ZEEK_NODE_CONFIG="${CONFIG_FILE}" "${NODE_PREFIX}/bin/wazuh-agent-configure" --check
    if [[ "${CONFIG_FILE}" != "${CONFIG_DIR}/zeek-node.conf" ]]; then
        install -m 0640 -o root -g zeek "${CONFIG_FILE}" "${CONFIG_DIR}/zeek-node.conf"
    fi

    systemctl stop wazuh-agent >/dev/null 2>&1 || true
    "${NODE_PREFIX}/bin/wazuh-agent-configure"
}

start_services() {
    systemctl enable zeek-nic-tune.service zeek.service wazuh-agent.service zeek-health.timer >/dev/null
    if grep -Eq '^ZEEK_INTEL_SYNC=("|'\'')?no' "${CONFIG_DIR}/zeek-node.conf"; then
        systemctl disable --now zeek-intel-sync.timer >/dev/null 2>&1 || true
    else
        systemctl enable zeek-intel-sync.timer >/dev/null
    fi
    # The report to Pulse runs only on an enrolled sensor.
    if [[ -e "${NODE_STATE_DIR}/sync/sensor.json" ]]; then systemctl enable zeek-sync.timer >/dev/null; fi
    (( START )) || { log "--no-start: services enabled but not started"; return 0; }

    log "starting Zeek"
    systemctl restart zeek-nic-tune.service
    systemctl restart zeek.service
    log "starting the Wazuh agent"
    systemctl restart wazuh-agent.service
    systemctl start zeek-health.timer
    systemctl is-enabled --quiet zeek-intel-sync.timer && systemctl start zeek-intel-sync.timer zeek-intel-sync.service

    local _
    for _ in $(seq 1 24); do
        grep -q "^status='connected'" /var/ossec/var/run/wazuh-agentd.state 2>/dev/null && break
        sleep 5
    done
    if grep -q "^status='connected'" /var/ossec/var/run/wazuh-agentd.state 2>/dev/null; then
        log "the Wazuh agent is connected to its manager"
    else
        log "WARNING: the Wazuh agent has not connected yet; see /var/ossec/logs/ossec.log"
    fi
    runuser -u zeek -- "${ZEEK_PREFIX}/bin/zeekctl" status | tee -a "${LOG_FILE}" >&2 || true
    if [[ -e "${NODE_STATE_DIR}/sync/sensor.json" ]]; then systemctl start zeek-sync.timer; fi
}

# -------------------------------------------- operating system updates --
# Apply OS_AUTO_UPDATES and OS_AUTO_REBOOT. A sensor on which automatic
# updates cannot be set up is still installed and still monitors; its
# health record says that they are not in place.
configure_os_updates() {
    if ! ZEEK_NODE_CONFIG="${CONFIG_DIR}/zeek-node.conf" "${NODE_PREFIX}/bin/zeek-node-os-updates" 2>&1 | tee -a "${LOG_FILE}" >&2; then
        log "WARNING: automatic operating system updates are NOT set up (above). The sensor is installed;"
        log "WARNING: run ${NODE_PREFIX}/bin/zeek-node-os-updates to try again, or set OS_AUTO_UPDATES=no."
    fi
}

# --------------------------------------------------------------- Pulse --
# Enrol the sensor with Pulse when asked to. A sensor that cannot be
# enrolled is still installed and still monitors: enrolment can be run
# again at any time with zeek-node-sync enrol.
enrol_with_pulse() {
    [[ -n "${PULSE_URL}" ]] || return 0
    local force=()
    [[ -e "${NODE_STATE_DIR}/sync/sensor.json" ]] && force=(--force)
    log "enrolling the sensor with Pulse at ${PULSE_URL}"
    if ZEEK_NODE_CONFIG="${CONFIG_FILE}" "${NODE_PREFIX}/bin/zeek-node-sync" enrol --url "${PULSE_URL}" \
            --code-file "${PULSE_CODE_FILE}" "${force[@]}" 2>&1 | tee -a "${LOG_FILE}" >&2; then
        # A code works once: do not leave it lying about.
        rm -f -- "${PULSE_CODE_FILE}"
        if (( START )); then "${NODE_PREFIX}/bin/zeek-node-sync" checkin --now 2>&1 | tee -a "${LOG_FILE}" >&2 || true; fi
    else
        log "WARNING: the sensor is NOT enrolled with Pulse (above). It is installed and monitoring;"
        log "WARNING: run ${NODE_PREFIX}/bin/zeek-node-sync enrol --url ${PULSE_URL} with a fresh code to try again."
    fi
}

main() {
    preflight
    ensure_config
    install_packages
    install_files
    install_ics
    configure_firewall
    configure
    configure_os_updates
    start_services
    enrol_with_pulse
    log "done"
}

main "$@"
