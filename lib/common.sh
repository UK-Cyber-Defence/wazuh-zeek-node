# shellcheck shell=bash
# shellcheck disable=SC2034  # constants and functions used by the scripts that source this file
# =============================================================================
#  UK Cyber Defence - Zeek node: shared shell functions
# -----------------------------------------------------------------------------
#  Sourced by the scripts in bin/. Loads and validates the node configuration
#  from the environment and, on bare metal, /etc/zeek-node/zeek-node.conf.
#
#  The configuration file is parsed, never sourced: only the keys listed in
#  CONFIG_KEYS are accepted and values are taken literally, so nothing in the
#  file can run as code. Environment variables take precedence over the file;
#  an empty value means the default.
# =============================================================================

readonly ZEEK_PREFIX="/opt/zeek"
readonly NODE_PREFIX="/opt/zeek-node"
readonly NODE_STATE_DIR="/var/lib/zeek-node"
readonly NODE_CONFIG_FILE="${ZEEK_NODE_CONFIG:-/etc/zeek-node/zeek-node.conf}"
readonly ZEEK_NODE_ETC="${ZEEK_PREFIX}/etc/zeek-node"
readonly HEALTH_LOG="${ZEEK_PREFIX}/logs/zeek_health.log"
# Written by zeek-node-os-updates when OS_AUTO_UPDATES=yes (bare metal).
readonly OS_UPDATES_APT_CONF="/etc/apt/apt.conf.d/99zeek-node-auto-upgrades"
# Created by the operating system when an installed update needs a restart.
readonly REBOOT_REQUIRED_FILE="/run/reboot-required"

# The release this sensor runs: the VERSION file beside lib/ (installed as
# /opt/zeek-node/VERSION, or the repository's own in a source tree).
_sensor_version() {
    local v="" f
    f="$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")/../VERSION"
    if [[ -r "${f}" ]]; then IFS= read -r v < "${f}" || true; fi
    [[ "${v}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]{1,24})?$ ]] || v="unknown"
    printf '%s' "${v}"
}
SENSOR_VERSION="$(_sensor_version)"
readonly SENSOR_VERSION

# Every configuration key, with its default.
declare -A CONFIG_DEFAULTS=(
    [ZEEK_INTERFACES]=""
    [ZEEK_WORKERS_PER_INTERFACE]="auto"
    [ZEEK_LOCAL_NETS]="10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7"
    [ZEEK_LOCAL_ZONES]=""
    [ZEEK_SENSOR_NAME]=""
    [ZEEK_CLIENT]=""
    [ZEEK_LOG_RETENTION_DAYS]="30"
    [ZEEK_CAPTURE_FILTER]=""
    [ZEEK_AF_PACKET_BUFFER_MB]="128"
    [ZEEK_NIC_TUNING]="yes"
    [ZEEK_SHIP_REJECTED]="no"
    [ZEEK_SCAN_IGNORE]=""
    [ZEEK_ALLOWED_SERVICE_DOMAINS]=""
    [ZEEK_DHCP_SERVERS]=""
    [ZEEK_DOMAIN_CONTROLLERS]=""
    [ZEEK_ICS_MASTERS]=""
    [ZEEK_ICS_ENGINEERING]=""
    [ZEEK_APPROVED_INBOUND_HOSTS]=""
    [ZEEK_FIRST_SEEN]="yes"
    [ZEEK_FIRST_SEEN_LEARN_DAYS]="7"
    [ZEEK_FIRST_SEEN_FORGET_DAYS]="180"
    [ZEEK_OT_NETS]=""
    [ZEEK_INTEL_SYNC]="yes"
    [ZEEK_INTEL_BASE_URL]="https://raw.githubusercontent.com/UK-Cyber-Defence/wazuh/main/lists"
    [ZEEK_ICS]="no"
    [ZEEK_ICS_REPEAT_MINUTES]="10"
    [WAZUH_MANAGER]=""
    [WAZUH_MANAGER_PORT]="1514"
    [WAZUH_REGISTRATION_SERVER]=""
    [WAZUH_REGISTRATION_PORT]="1515"
    [WAZUH_REGISTRATION_PASSWORD_FILE]="/etc/zeek-node/wazuh-registration.pass"
    [WAZUH_MANAGER_CA_FILE]=""
    [WAZUH_AGENT_NAME]=""
    [WAZUH_AGENT_GROUPS]=""
    [WAZUH_LOGS]="default"
    [WAZUH_EPS]="500"
    [WAZUH_HOST_MONITORING]="yes"
    [OS_AUTO_UPDATES]="yes"
    [OS_AUTO_REBOOT]="no"
)

# The Zeek logs shipped by default: what the word "default" in WAZUH_LOGS
# stands for. New logs added here reach every sensor whose WAZUH_LOGS
# contains "default" when it is upgraded.
readonly DEFAULT_WAZUH_LOGS="notice intel conn_wazuh files_wazuh ics_wazuh kerberos_wazuh ntlm_wazuh dce_rpc_wazuh smb_files_wazuh dns http ssl ssh ftp snmp rdp software smb_mapping capture_loss reporter"

# Earlier releases wrote their default list into the configuration file.
# A WAZUH_LOGS that still holds one of them exactly was never changed by
# hand, so it is read as "default" and follows the current defaults.
readonly -a PREVIOUS_DEFAULT_WAZUH_LOGS=(
    "notice intel conn_wazuh files_wazuh dns http ssl ssh ftp snmp rdp software smb_mapping capture_loss reporter"
    "notice intel conn_wazuh files_wazuh ics_wazuh dns http ssl ssh ftp snmp rdp software smb_mapping capture_loss reporter"
)

# Zeek logs the agent may ship (WAZUH_LOGS must be a subset).
readonly SHIPPABLE_LOGS="notice intel conn conn_wazuh files files_wazuh ics_wazuh dns http ssl x509 ssh ftp snmp rdp software smb_mapping smb_files smb_files_wazuh kerberos kerberos_wazuh ntlm ntlm_wazuh dce_rpc dce_rpc_wazuh modbus dnp3 mqtt_connect ldap dhcp weird capture_loss reporter known_hosts known_services"

# Intel lists converted by zeek-node-intel-sync (see lib/intel-lists.conf).
readonly INTEL_LISTS_FILE="${NODE_PREFIX}/lib/intel-lists.conf"

# Print the intel list table without comments: name path type, one per line.
intel_lists() {
    local f="${INTEL_LISTS_FILE}"
    [[ -f "${f}" ]] || f="$(dirname -- "${BASH_SOURCE[0]}")/intel-lists.conf"
    grep -Ev '^[[:space:]]*(#|$)' -- "${f}"
}

# ICS parsers installed by zeek-node-ics-install (see lib/ics-packages.conf).
readonly ICS_PACKAGES_FILE="${NODE_PREFIX}/lib/ics-packages.conf"

# Print the pinned ICS parsers: name commit url, one per line. Refuses a
# line that is not a cisagov GitHub repository at a full commit hash.
ics_packages() {
    local f="${ICS_PACKAGES_FILE}" name commit url extra
    [[ -f "${f}" ]] || f="$(dirname -- "${BASH_SOURCE[0]}")/ics-packages.conf"
    while IFS=$' \t' read -r name commit url extra; do
        [[ -z "${name}" || "${name}" == \#* ]] && continue
        [[ "${name}" =~ ^icsnpp-[a-z0-9-]{1,40}$ && "${commit}" =~ ^[0-9a-f]{40}$ &&
           "${url}" == "https://github.com/cisagov/${name}" && -z "${extra}" ]] ||
            die "malformed line in ${f}: ${name} ${commit} ${url}"
        printf '%s %s %s\n' "${name}" "${commit}" "${url}"
    done < "${f}"
}

# True in the Docker deployment, whose image sets ZEEK_NODE_CONTAINER. The
# host's operating system is not the container's business.
in_container() { [[ "${ZEEK_NODE_CONTAINER:-}" == yes ]]; }

# Automatic operating system updates as they actually are: "on" when the
# sensor's apt configuration file and unattended-upgrades are both in place.
os_updates_state() {
    if [[ -f "${OS_UPDATES_APT_CONF}" ]] && command -v unattended-upgrade >/dev/null; then
        printf 'on\n'
    else
        printf 'off\n'
    fi
}

# ------------------------------------------------------------------ logging --
ts()   { date -u '+%Y-%m-%dT%H:%M:%SZ'; }
log()  { printf '%s [%s] %s\n' "$(ts)" "${SCRIPT_NAME:-zeek-node}" "$*" >&2; }
die()  { log "ERROR: $*"; exit 1; }

# ------------------------------------------------------------ configuration --
_config_file_is_safe() {   # $1 = file
    local f=$1 owner mode
    owner="$(stat -c '%u' -- "${f}")"
    mode="$(stat -c '%a' -- "${f}")"
    [[ "${owner}" == 0 ]] || { log "refusing ${f}: not owned by root"; return 1; }
    (( (8#${mode} & 8#022) == 0 )) || { log "refusing ${f}: writable by group or others (mode ${mode})"; return 1; }
    [[ ! -L "${f}" ]] || { log "refusing ${f}: is a symlink"; return 1; }
}

load_config() {
    local key line value file_value
    declare -gA CFG=()
    declare -A FILE_VALUES=()

    if [[ -f "${NODE_CONFIG_FILE}" ]]; then
        _config_file_is_safe "${NODE_CONFIG_FILE}" || die "unsafe configuration file"
        local n=0
        while IFS= read -r line || [[ -n "${line}" ]]; do
            n=$((n + 1))
            line="${line%$'\r'}"
            [[ "${line}" =~ ^[[:space:]]*(#|$) ]] && continue
            if [[ ! "${line}" =~ ^([A-Z][A-Z0-9_]*)=(.*)$ ]]; then
                die "${NODE_CONFIG_FILE}:${n}: expected KEY=value"
            fi
            key="${BASH_REMATCH[1]}"
            value="${BASH_REMATCH[2]}"
            [[ -v "CONFIG_DEFAULTS[${key}]" ]] || die "${NODE_CONFIG_FILE}:${n}: unknown key ${key}"
            # Strip one pair of matching surrounding quotes; nothing is expanded.
            if [[ "${value}" =~ ^\"(.*)\"$ || "${value}" =~ ^\'(.*)\'$ ]]; then
                value="${BASH_REMATCH[1]}"
            fi
            FILE_VALUES["${key}"]="${value}"
        done < "${NODE_CONFIG_FILE}"
    fi

    # An empty value, from either source, means "use the default".
    for key in "${!CONFIG_DEFAULTS[@]}"; do
        file_value="${FILE_VALUES[${key}]-}"
        if [[ -n "${!key-}" ]]; then
            CFG["${key}"]="${!key}"
        elif [[ -n "${file_value}" ]]; then
            CFG["${key}"]="${file_value}"
        else
            CFG["${key}"]="${CONFIG_DEFAULTS[${key}]}"
        fi
    done

    # Derived defaults.
    [[ -n "${CFG[ZEEK_SENSOR_NAME]}" ]] || CFG[ZEEK_SENSOR_NAME]="$(hostname -s 2>/dev/null || echo zeek-node)"
    [[ -n "${CFG[WAZUH_AGENT_NAME]}" ]] || CFG[WAZUH_AGENT_NAME]="${CFG[ZEEK_SENSOR_NAME]}"
    [[ -n "${CFG[WAZUH_REGISTRATION_SERVER]}" ]] || CFG[WAZUH_REGISTRATION_SERVER]="${CFG[WAZUH_MANAGER]}"
    if [[ -z "${CFG[WAZUH_AGENT_GROUPS]}" ]]; then
        if [[ -n "${CFG[ZEEK_CLIENT]}" ]]; then
            CFG[WAZUH_AGENT_GROUPS]="Linux_${CFG[ZEEK_CLIENT]}"
        else
            CFG[WAZUH_AGENT_GROUPS]="default"
        fi
    fi
    return 0
}

# Split a comma- or space-separated list into the array named by $2.
split_list() {   # $1 = value, $2 = array name
    local -n _out=$2
    local IFS=$', \t\n'
    set -f
    # shellcheck disable=SC2206  # word splitting on IFS is the intent; globbing is off
    _out=($1)
    set +f
}

# The logs to ship, from WAZUH_LOGS, into the array named $1 (in order,
# without repeats). "default" stands for DEFAULT_WAZUH_LOGS, a name adds a
# log and "-name" drops one, read from left to right: for example
# "default modbus -software". An earlier release's default list counts as
# "default". Sets WAZUH_LOGS_EXPLICIT=1 when the value does not use the
# defaults at all.
WAZUH_LOGS_EXPLICIT=0
wazuh_logs() {   # $1 = array name
    # The callers set IFS to newline and tab; the lists here are joined and
    # compared with spaces. Local names carry a prefix so that the caller's
    # array (the nameref target) is never shadowed.
    local IFS=' '
    local -n _wl_out=$1
    local -a _wl_items _wl_defaults _wl_kept
    local _wl_i _wl_d _wl_p _wl_uses_default=0
    split_list "${CFG[WAZUH_LOGS]}" _wl_items
    split_list "${DEFAULT_WAZUH_LOGS}" _wl_defaults
    for _wl_p in "${PREVIOUS_DEFAULT_WAZUH_LOGS[@]}"; do
        [[ "${_wl_items[*]}" == "${_wl_p}" ]] && _wl_items=(default)
    done
    _wl_out=()
    for _wl_i in "${_wl_items[@]}"; do
        case "${_wl_i}" in
            default)
                _wl_uses_default=1
                for _wl_d in "${_wl_defaults[@]}"; do
                    [[ " ${_wl_out[*]} " == *" ${_wl_d} "* ]] || _wl_out+=("${_wl_d}")
                done ;;
            -*)
                _wl_kept=()
                for _wl_d in "${_wl_out[@]}"; do [[ "${_wl_d}" == "${_wl_i#-}" ]] || _wl_kept+=("${_wl_d}"); done
                _wl_out=("${_wl_kept[@]}") ;;
            *)
                [[ " ${_wl_out[*]} " == *" ${_wl_i} "* ]] || _wl_out+=("${_wl_i}") ;;
        esac
    done
    WAZUH_LOGS_EXPLICIT=$(( ! _wl_uses_default ))
}

# ---------------------------------------------------------------- validation --
_re_check() {   # $1 = key, $2 = value, $3 = regex, $4 = description
    [[ "$2" =~ $3 ]] || die "invalid ${1} '${2}': ${4}"
}

valid_yes_no()  { _re_check "$1" "$2" '^(yes|no)$' "use yes or no"; }
valid_uint()    { _re_check "$1" "$2" '^[1-9][0-9]{0,8}$' "use a whole number"; }
valid_port()    { valid_uint "$1" "$2"; (( $2 <= 65535 )) || die "invalid ${1} '${2}': port out of range"; }
valid_host()    { _re_check "$1" "$2" '^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$|^[0-9A-Fa-f:]+$' "use a host name or address"; }
valid_domain()  { _re_check "$1" "$2" '^[A-Za-z0-9]([A-Za-z0-9-]{0,62}\.)+[A-Za-z0-9-]{1,63}$' "use a domain name such as teamviewer.com"; }
valid_name()    { _re_check "$1" "$2" '^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$' "letters, digits, dot, dash and underscore only"; }

valid_addr() {  # $1 = key, $2 = value: one IPv4 or IPv6 address
    local v=$2
    if [[ "${v}" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
        local o
        for o in 1 2 3 4; do (( BASH_REMATCH[o] <= 255 )) || die "invalid ${1} '${v}'"; done
    elif [[ ! "${v}" =~ ^[0-9A-Fa-f:]*:[0-9A-Fa-f:]*$ ]]; then
        die "invalid ${1} '${v}': use IP addresses such as 10.0.0.1"
    fi
}

valid_addr_or_cidr() {  # $1 = key, $2 = value: an address, or a network in CIDR notation
    if [[ "$2" == */* ]]; then valid_cidr "$1" "$2"; else valid_addr "$1" "$2"; fi
}

valid_cidr() {  # $1 = key, $2 = value
    local v=$2
    if [[ "${v}" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})/([0-9]{1,2})$ ]]; then
        local o
        for o in 1 2 3 4; do (( BASH_REMATCH[o] <= 255 )) || die "invalid ${1} '${v}'"; done
        (( BASH_REMATCH[5] <= 32 )) || die "invalid ${1} '${v}'"
    elif [[ "${v}" =~ ^[0-9A-Fa-f:]+/([0-9]{1,3})$ ]]; then
        (( BASH_REMATCH[1] <= 128 )) || die "invalid ${1} '${v}'"
    else
        die "invalid ${1} '${v}': use CIDR notation such as 10.0.0.0/8"
    fi
}

validate_zeek_config() {
    local -a items
    local i

    [[ -n "${CFG[ZEEK_INTERFACES]}" ]] || die "ZEEK_INTERFACES is not set: name the capture interface(s)"
    split_list "${CFG[ZEEK_INTERFACES]}" items
    for i in "${items[@]}"; do
        _re_check ZEEK_INTERFACES "${i}" '^[A-Za-z0-9][A-Za-z0-9_.@-]{0,14}$' "not a Linux interface name"
    done

    [[ "${CFG[ZEEK_WORKERS_PER_INTERFACE]}" == auto ]] || valid_uint ZEEK_WORKERS_PER_INTERFACE "${CFG[ZEEK_WORKERS_PER_INTERFACE]}"

    split_list "${CFG[ZEEK_LOCAL_NETS]}" items
    (( ${#items[@]} > 0 )) || die "ZEEK_LOCAL_NETS is empty"
    for i in "${items[@]}"; do valid_cidr ZEEK_LOCAL_NETS "${i}"; done

    split_list "${CFG[ZEEK_SCAN_IGNORE]}" items
    for i in "${items[@]}"; do valid_cidr ZEEK_SCAN_IGNORE "${i}"; done

    split_list "${CFG[ZEEK_ALLOWED_SERVICE_DOMAINS]}" items
    for i in "${items[@]}"; do valid_domain ZEEK_ALLOWED_SERVICE_DOMAINS "${i}"; done
    split_list "${CFG[ZEEK_DHCP_SERVERS]}" items
    for i in "${items[@]}"; do valid_addr ZEEK_DHCP_SERVERS "${i}"; done
    local role
    for role in ZEEK_DOMAIN_CONTROLLERS ZEEK_ICS_MASTERS ZEEK_ICS_ENGINEERING ZEEK_APPROVED_INBOUND_HOSTS; do
        split_list "${CFG[${role}]}" items
        (( ${#items[@]} <= 256 )) || die "${role} lists more than 256 entries"
        for i in "${items[@]}"; do valid_addr_or_cidr "${role}" "${i}"; done
    done
    valid_yes_no ZEEK_FIRST_SEEN "${CFG[ZEEK_FIRST_SEEN]}"
    _re_check ZEEK_FIRST_SEEN_LEARN_DAYS "${CFG[ZEEK_FIRST_SEEN_LEARN_DAYS]}" '^[0-9]{1,3}$' "use a number of days, 0 or more"
    (( 10#${CFG[ZEEK_FIRST_SEEN_LEARN_DAYS]} <= 365 )) || die "ZEEK_FIRST_SEEN_LEARN_DAYS is longer than a year"
    _re_check ZEEK_FIRST_SEEN_FORGET_DAYS "${CFG[ZEEK_FIRST_SEEN_FORGET_DAYS]}" '^[0-9]{1,4}$' "use a number of days, or 0 never to forget"
    split_list "${CFG[ZEEK_OT_NETS]}" items
    for i in "${items[@]}"; do valid_cidr ZEEK_OT_NETS "${i}"; done

    split_list "${CFG[ZEEK_LOCAL_ZONES]}" items
    for i in "${items[@]}"; do
        _re_check ZEEK_LOCAL_ZONES "${i}" '^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$' "use DNS zone names"
    done

    valid_name ZEEK_SENSOR_NAME "${CFG[ZEEK_SENSOR_NAME]}"
    [[ -z "${CFG[ZEEK_CLIENT]}" ]] || _re_check ZEEK_CLIENT "${CFG[ZEEK_CLIENT]}" '^[A-Za-z0-9_-]{1,32}$' "use the client short code"
    valid_uint ZEEK_LOG_RETENTION_DAYS "${CFG[ZEEK_LOG_RETENTION_DAYS]}"
    valid_uint ZEEK_AF_PACKET_BUFFER_MB "${CFG[ZEEK_AF_PACKET_BUFFER_MB]}"
    (( CFG[ZEEK_AF_PACKET_BUFFER_MB] <= 4096 )) || die "ZEEK_AF_PACKET_BUFFER_MB is larger than 4096"
    valid_yes_no OS_AUTO_UPDATES "${CFG[OS_AUTO_UPDATES]}"
    _re_check OS_AUTO_REBOOT "${CFG[OS_AUTO_REBOOT]}" '^(no|([01][0-9]|2[0-3]):[0-5][0-9])$' "use a time such as 03:30, or no"
    valid_yes_no ZEEK_NIC_TUNING "${CFG[ZEEK_NIC_TUNING]}"
    valid_yes_no ZEEK_SHIP_REJECTED "${CFG[ZEEK_SHIP_REJECTED]}"
    valid_yes_no ZEEK_INTEL_SYNC "${CFG[ZEEK_INTEL_SYNC]}"
    valid_yes_no ZEEK_ICS "${CFG[ZEEK_ICS]}"
    valid_uint ZEEK_ICS_REPEAT_MINUTES "${CFG[ZEEK_ICS_REPEAT_MINUTES]}"
    (( CFG[ZEEK_ICS_REPEAT_MINUTES] <= 1440 )) || die "ZEEK_ICS_REPEAT_MINUTES is larger than 1440 (a day)"
    _re_check ZEEK_INTEL_BASE_URL "${CFG[ZEEK_INTEL_BASE_URL]}" '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$' "use an https:// URL"

    # The filter is passed to Zeek inside a quoted string.
    _re_check ZEEK_CAPTURE_FILTER "${CFG[ZEEK_CAPTURE_FILTER]}" '^[A-Za-z0-9 ./:()!&|<>=-]*$' "characters not allowed in a BPF filter here"
}

validate_wazuh_config() {
    local -a items
    local i
    [[ -n "${CFG[WAZUH_MANAGER]}" ]] || die "WAZUH_MANAGER is not set: name the Wazuh manager this sensor reports to"
    valid_host WAZUH_MANAGER "${CFG[WAZUH_MANAGER]}"
    valid_host WAZUH_REGISTRATION_SERVER "${CFG[WAZUH_REGISTRATION_SERVER]}"
    valid_port WAZUH_MANAGER_PORT "${CFG[WAZUH_MANAGER_PORT]}"
    valid_port WAZUH_REGISTRATION_PORT "${CFG[WAZUH_REGISTRATION_PORT]}"
    valid_name WAZUH_AGENT_NAME "${CFG[WAZUH_AGENT_NAME]}"
    [[ "${CFG[WAZUH_AGENT_NAME]}" != .* ]] || die "WAZUH_AGENT_NAME must not start with a dot"
    _re_check WAZUH_AGENT_GROUPS "${CFG[WAZUH_AGENT_GROUPS]}" '^[A-Za-z0-9_.-]{1,255}(,[A-Za-z0-9_.-]{1,255})*$' "comma-separated group names"
    valid_uint WAZUH_EPS "${CFG[WAZUH_EPS]}"
    (( CFG[WAZUH_EPS] <= 1000 )) || die "WAZUH_EPS above 1000 is not supported by the agent"
    valid_yes_no WAZUH_HOST_MONITORING "${CFG[WAZUH_HOST_MONITORING]}"
    _re_check WAZUH_REGISTRATION_PASSWORD_FILE "${CFG[WAZUH_REGISTRATION_PASSWORD_FILE]}" '^/[A-Za-z0-9._/-]+$' "use an absolute path"
    [[ -z "${CFG[WAZUH_MANAGER_CA_FILE]}" ]] || _re_check WAZUH_MANAGER_CA_FILE "${CFG[WAZUH_MANAGER_CA_FILE]}" '^/[A-Za-z0-9._/-]+$' "use an absolute path"

    split_list "${CFG[WAZUH_LOGS]}" items
    for i in "${items[@]}"; do
        [[ "${i}" == default ]] && continue
        [[ " ${SHIPPABLE_LOGS} " == *" ${i#-} "* ]] || die "WAZUH_LOGS: '${i#-}' is not a log this node can ship (default ${SHIPPABLE_LOGS})"
    done
    wazuh_logs items
    (( ${#items[@]} > 0 )) || die "WAZUH_LOGS ships no logs"
}

# Write stdin to $1 atomically with owner $2 and mode $3, only if it changed.
# Returns 0 if the file was changed, 1 if it was already up to date.
write_file() {   # $1 = path, $2 = owner:group, $3 = mode
    local dst=$1 owner=$2 mode=$3 tmp
    tmp="$(mktemp --tmpdir="$(dirname -- "${dst}")" .zeek-node.XXXXXX)"
    cat > "${tmp}"
    chown "${owner}" "${tmp}"
    chmod "${mode}" "${tmp}"
    if [[ -f "${dst}" ]] && cmp -s -- "${tmp}" "${dst}" &&
       [[ "$(stat -c '%U:%G %a' -- "${dst}")" == "$(stat -c '%U:%G %a' -- "${tmp}")" ]]; then
        rm -f -- "${tmp}"
        return 1
    fi
    mv -f -- "${tmp}" "${dst}"
    return 0
}
