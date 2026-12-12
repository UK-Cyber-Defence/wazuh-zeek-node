#!/usr/bin/env bash
# =============================================================================
#  UK Cyber Defence - Zeek node: tests of the Pulse synchronisation agent
# -----------------------------------------------------------------------------
#  Usage : tests/sync-tests.sh
#
#  Runs bin/zeek-node-sync in a throwaway container against
#  tests/pulse-mock.py, a stand-in for Pulse's sensor interface, over HTTPS
#  with a certificate made for the test. Nothing outside the container is
#  contacted but the package mirror. It checks that the agent:
#
#    - signs requests exactly as the specification's test vector does;
#    - enrols with a one-time code, keeps its key to itself, and reports the
#      sensor's settings in the types Pulse expects;
#    - refuses to enrol over anything but HTTPS, and leaves no key behind
#      when enrolment is refused;
#    - reports the sensor's health, versions and capture loss as zeek-sync,
#      only when a report is due, and never follows a redirect;
#    - stops reporting when Pulse revokes the sensor, and says so;
#
#  and that the stand-in, as Pulse must, refuses a replayed request, an
#  altered body, an unknown sensor, a stale clock and an oversized body.
#
#  Needs Docker. SYNC_TEST_IMAGE picks the image (default ubuntu:26.04).
# =============================================================================

set -uo pipefail
export LC_ALL=C

if [[ "${1:-}" != "--inside" ]]; then
    ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
    exec docker run --rm -v "${ROOT}:/repo:ro" "${SYNC_TEST_IMAGE:-ubuntu:26.04}" bash /repo/tests/sync-tests.sh --inside
fi

# ------------------------------------------------- inside the container ----
export DEBIAN_FRONTEND=noninteractive
if ! command -v python3 >/dev/null || ! command -v openssl >/dev/null; then
    if ! { apt-get update -q && apt-get install -y -q --no-install-recommends python3 openssl ca-certificates; } >/dev/null 2>&1; then
        echo "cannot install python3 and openssl in the test container" >&2; exit 2
    fi
fi

# A sensor, as far as the agent can tell.
mkdir -p /opt/zeek-node/bin /opt/zeek-node/lib /opt/zeek/bin /opt/zeek/etc /opt/zeek/logs/current /etc/zeek-node /t /m
cp /repo/bin/zeek-node-sync /repo/bin/zeek-node-settings /opt/zeek-node/bin/
cp /repo/lib/common.sh /repo/lib/managed-settings.conf /opt/zeek-node/lib/
cp /repo/VERSION /opt/zeek-node/VERSION
getent group zeek >/dev/null || groupadd --system zeek
getent passwd zeek >/dev/null || useradd --system --gid zeek --no-create-home --shell /usr/sbin/nologin zeek
groupadd --system zeek-sync && useradd --system --gid zeek-sync --groups zeek --no-create-home --shell /usr/sbin/nologin zeek-sync
cat > /etc/zeek-node/zeek-node.conf <<'EOF'
ZEEK_INTERFACES=eth1
ZEEK_SENSOR_NAME=oty-pi-01
ZEEK_CLIENT=otyhea
WAZUH_MANAGER=manager.example.invalid
ZEEK_LOCAL_NETS=10.0.0.0/8, 192.168.10.0/24
ZEEK_ICS_MASTERS=10.20.30.10
ZEEK_ICS=yes
ZEEK_FIRST_SEEN_LEARN_DAYS=07
WAZUH_LOGS=default -dns
EOF
chmod 0640 /etc/zeek-node/zeek-node.conf
printf '#!/bin/sh\necho "zeek version 9.0.2"\n' > /opt/zeek/bin/zeek && chmod 0755 /opt/zeek/bin/zeek
printf '[logger]\ntype=logger\nhost=localhost\n[worker-1]\ntype=worker\nhost=localhost\ninterface=af_packet::eth1\n[worker-2]\ntype=worker\nhost=localhost\ninterface=af_packet::eth1\n' > /opt/zeek/etc/node.cfg
printf '%s\n' '{"ts":"2026-12-06T08:00:00Z","_path":"zeek_health","_sensor":"oty-pi-01","_client":"otyhea","version":"1.0.0","health":"ok","nodes_running":5,"nodes_total":5,"crashed":"","disk_used_pct":41,"message":""}' > /opt/zeek/logs/zeek_health.log
printf '%s\n' '{"ts":1765008000.0,"percent_lost":0.0213}' > /opt/zeek/logs/current/capture_loss.log
chown -R zeek:zeek /opt/zeek/logs && chmod -R g+rX,o-rwx /opt/zeek/logs
chgrp zeek /opt/zeek/etc/node.cfg && chmod 0640 /opt/zeek/etc/node.cfg

readonly S=/opt/zeek-node/bin/zeek-node-sync
readonly STATE=/var/lib/zeek-node/sync
readonly URL="https://localhost:8443"
readonly CODE="ABCD-EFGH-JKMN-PQRS"

# The stand-in for Pulse, with a certificate the test trusts.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" -keyout /m/key.pem -out /m/cert.pem >/dev/null 2>&1
export SSL_CERT_FILE=/m/cert.pem
chmod 0644 /m/cert.pem
code_hash="$(printf '%s' "${CODE//-/}" | sha256sum | cut -d' ' -f1)"
other_hash="$(printf '%s' "ZZZZZZZZZZZZZZZZ" | sha256sum | cut -d' ' -f1)"
printf '[{"name":"oty-pi-01","client":"OTYHEA","code_sha256":"%s"},{"name":"another","client":"otyhea","code_sha256":"%s"}]\n' \
    "${code_hash}" "${other_hash}" > /m/sensors.json
python3 -I /repo/tests/pulse-mock.py --dir /m --port 8443 --cert /m/cert.pem --key /m/key.pem &
for _ in $(seq 1 50); do [[ -e /m/ready ]] && break; sleep 0.1; done
[[ -e /m/ready ]] || { echo "the stand-in for Pulse did not start" >&2; exit 2; }

pass=0; fail=0
ok()  { pass=$((pass + 1)); echo "  PASS $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL $1"; }
expect() {   # $1 = wanted exit status, $2 = description, rest = command
    local want="$1" what="$2" got; shift 2
    "$@" > /t/out 2>&1; got=$?
    if [[ "${got}" == "${want}" ]]; then ok "${what}"; else bad "${what} (exit ${got}, wanted ${want})"; tail -n 4 /t/out; fi
}
check() {    # $1 = description, rest = a test that must succeed
    local what="$1"; shift
    if "$@" >/dev/null 2>&1; then ok "${what}"; else bad "${what}"; fi
}
requests() { if [[ -f /m/requests.jsonl ]]; then wc -l < /m/requests.jsonl; else echo 0; fi; }
last_result() { tail -n 1 /m/requests.jsonl | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["result"])'; }
control() { printf '%s\n' "$1" > /m/control.json; }
pyjson() { python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2], {"d": d}))' "$1" "$2"; }

# --- The specification's test vector (Appendix B.1): same key, same string, same signature.
python3 -I - > /t/vector 2>&1 <<'EOF'
import base64, importlib.machinery, importlib.util, os
loader = importlib.machinery.SourceFileLoader("sync", "/opt/zeek-node/bin/zeek-node-sync")
spec = importlib.util.spec_from_loader("sync", loader); sync = importlib.util.module_from_spec(spec); loader.exec_module(sync)
seed = bytes(range(1, 33))
der = bytes.fromhex("302e020100300506032b657004220420") + seed
pem = b"-----BEGIN PRIVATE KEY-----\n" + base64.encodebytes(der) + b"-----END PRIVATE KEY-----\n"
os.makedirs("/t/v", exist_ok=True)
open("/t/v/key.pem", "wb").write(pem)
body = b'{"software":{"edition":"pinode","version":"1.0.0"},"config":{"version":7,"state":"applied"}}'
string = sync.string_to_sign("POST", "/api/v1/sensor/checkin", 1765008000, "q83vEjRWeJCrze8SNFZ4kA", body)
assert base64.b64encode(sync.public_key("/t/v/key.pem")).decode() == "ebVWLo/mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ=", "public key"
assert string.decode().split("\n")[5] == "f861bcb265f81ca068373c2d20292edf9e3d1790cdd24b9559d49bfb3905ddac", "body hash"
got = base64.b64encode(sync.sign("/t/v/key.pem", string)).decode()
assert got == "I5Cgx4wUpQ2cmrDCAytxiHT6ZW1a6sHXG4DLrL9zivmEFxaIiHjDp9QUslbVkfUpazWXvzhoY0/aFzR+YSMzAA==", got
print("ok")
EOF
check "requests are signed as the specification's test vector" grep -qx ok /t/vector

# --- Before enrolment.
expect 2 "status says the sensor is not enrolled" "${S}" status
expect 2 "checkin does nothing before enrolment" "${S}" checkin --now
check "and sends nothing" test "$(requests)" = 0

# --- Enrolment that must fail.
printf '%s\n' "${CODE}" > /t/code
expect 1 "enrol refuses a plain http address" "${S}" enrol --url "http://localhost:8443" --code-file /t/code
expect 1 "enrol refuses an address with a path" "${S}" enrol --url "${URL}/x" --code-file /t/code
printf 'not a code\n' > /t/badcode
expect 1 "enrol refuses something that is not a code" "${S}" enrol --url "${URL}" --code-file /t/badcode
printf 'WXYZ-WXYZ-WXYZ-WXYZ\n' > /t/wrongcode
expect 1 "enrol with the wrong code is refused" "${S}" enrol --url "${URL}" --code-file /t/wrongcode
check "Pulse answered as for any other failure" test "$(last_result)" = unauthorised
check "no key is left after a refused enrolment" test ! -e "${STATE}/key.pem" -a ! -e "${STATE}/key.pem.new" -a ! -e "${STATE}/sensor.json"
expect 1 "enrol as an ordinary user is refused" setpriv --reuid=zeek-sync --regid=zeek-sync --clear-groups "${S}" enrol --url "${URL}" --code-file /t/code

# --- Enrolment.
expect 0 "enrol with the right code" "${S}" enrol --url "${URL}" --code-file /t/code
check "the key belongs to zeek-sync alone" test "$(stat -c '%a %U' "${STATE}/key.pem")" = "400 zeek-sync"
check "the state directory is closed to others" test "$(stat -c '%a %U' "${STATE}")" = "700 zeek-sync"
check "Pulse holds the sensor's public key and nothing else of the key" \
    test "$(pyjson /m/sensors.json 'len(__import__("base64").b64decode(d[0]["public_key"]))')" = 32
check "lists reach Pulse as lists" test "$(pyjson /m/sensors.json 'd[0]["settings"]["ZEEK_LOCAL_NETS"]')" = "['10.0.0.0/8', '192.168.10.0/24']"
check "yes and no reach Pulse as true and false" test "$(pyjson /m/sensors.json 'd[0]["settings"]["ZEEK_ICS"] is True and d[0]["settings"]["ZEEK_SHIP_REJECTED"] is False')" = True
check "numbers reach Pulse as numbers" test "$(pyjson /m/sensors.json 'd[0]["settings"]["ZEEK_FIRST_SEEN_LEARN_DAYS"]')" = 7
check "the site roles are among the settings" test "$(pyjson /m/sensors.json 'd[0]["settings"]["ZEEK_ICS_MASTERS"]')" = "['10.20.30.10']"
check "no local setting is sent" test "$(pyjson /m/sensors.json 'sorted(k for k in d[0]["settings"] if k.startswith(("WAZUH_MANAGER", "WAZUH_REG", "WAZUH_AGENT")) or k in ("ZEEK_INTERFACES", "ZEEK_SENSOR_NAME", "ZEEK_CLIENT"))')" = "[]"
expect 1 "enrolling again needs --force" "${S}" enrol --url "${URL}" --code-file /t/code
expect 1 "a used code does not work again, even with --force" "${S}" enrol --url "${URL}" --code-file /t/code --force
check "the first key survives the refused second enrolment" test "$(stat -c '%a %U' "${STATE}/key.pem")" = "400 zeek-sync"

# --- Reports.
expect 0 "checkin sends a report" "${S}" checkin --now
check "Pulse accepted it" test "$(last_result)" = ok
check "it carries the health record" test "$(pyjson /m/sensors.json 'd[0]["last_checkin"]["health"]["health"], d[0]["last_checkin"]["health"]["nodes_total"]')" = "('ok', 5)"
check "it carries the versions" test "$(pyjson /m/sensors.json 'd[0]["last_checkin"]["software"]["version"] == open("/repo/VERSION").read().strip() and d[0]["last_checkin"]["software"]["zeek"] == "9.0.2"')" = True
check "it says the sensor only reports (schema 0, no configuration from Pulse)" \
    test "$(pyjson /m/sensors.json 'd[0]["last_checkin"]["software"]["config_schema"], d[0]["last_checkin"]["config"]["state"]')" = "(0, 'none')"
check "it carries the capture interface and loss" test "$(pyjson /m/sensors.json 'd[0]["last_checkin"]["capture"]')" = "{'interfaces': ['eth1'], 'loss_pct': 0.02}"
check "the report was sent as zeek-sync" test "$(stat -c '%U' "${STATE}/last.json")" = zeek-sync
expect 0 "status reports the accepted report" "${S}" status
sent="$(requests)"
expect 0 "checkin before the next report is due" "${S}" checkin
check "sends nothing" test "$(requests)" = "${sent}"

# --- What Pulse must refuse: the last accepted request again, and altered.
python3 -I - > /t/replay 2>&1 <<'EOF'
import base64, json, ssl, urllib.request, urllib.error
last = [json.loads(l) for l in open("/m/requests.jsonl") if json.loads(l)["result"] == "ok"][-1]
def send(headers, body):
    req = urllib.request.Request("https://localhost:8443/api/v1/sensor/checkin", data=body, method="POST",
                                 headers=dict(headers, **{"Content-Type": "application/json"}))
    try:
        with urllib.request.urlopen(req, context=ssl.create_default_context()) as r: return r.status, r.read().decode()
    except urllib.error.HTTPError as e: return e.code, e.read().decode()
body = base64.b64decode(last["body_b64"])
print("replay", *send(last["headers"], body))
fresh = dict(last["headers"], **{"X-Sensor-Nonce": "AAAAAAAAAAAAAAAAAAAAAA"})
print("altered", *send(fresh, body.replace(b'"ok"', b'"OK"')))
print("unknown", *send(dict(last["headers"], **{"X-Sensor-Id": "sn_ZZZZZZZZZZZZZZZZZZZZ"}), body))
print("large", *send(last["headers"], b"x" * (300 * 1024)))
EOF
check "Pulse refuses a replayed request" grep -q '^replay 401 .*"unauthorised"' /t/replay
check "Pulse refuses a body altered after signing" grep -q '^altered 401 .*"unauthorised"' /t/replay
check "Pulse answers an unknown sensor exactly as a bad signature" grep -q '^unknown 401 .*"unauthorised"' /t/replay
check "Pulse refuses an oversized body" grep -q '^large 413 ' /t/replay

# --- Answers the agent must handle.
control '{"checkin_interval_s": 900}'
expect 0 "checkin when Pulse asks for a longer interval" "${S}" checkin --now
check "the interval is taken" test "$(pyjson "${STATE}/last.json" 'd["checkin_interval_s"]')" = 900
control '{"checkin_interval_s": 1}'
expect 0 "checkin when Pulse asks for an absurd interval" "${S}" checkin --now
check "the interval is held to a minute at least" test "$(pyjson "${STATE}/last.json" 'd["checkin_interval_s"]')" = 60
control '{"clock_offset": 1000}'
expect 1 "checkin when the clocks differ" "${S}" checkin --now
check "is recorded as a clock problem" test "$(pyjson "${STATE}/last.json" 'd["error"]')" = clock_skew
control '{"redirect": "https://localhost:8443/elsewhere"}'
sent="$(requests)"
expect 1 "checkin when Pulse redirects" "${S}" checkin --now
check "the redirect is not followed" test "$(requests)" = "$((sent + 1))"
control '{}'
SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt expect 1 "checkin when the certificate is not trusted" "${S}" checkin --now
check "is recorded as unreachable" test "$(pyjson "${STATE}/last.json" 'd["error"]')" = unreachable
expect 1 "status reports the failure" "${S}" status
expect 0 "checkin works again afterwards" "${S}" checkin --now

# --- Revocation.
control '{"revoke": true}'
expect 1 "checkin after Pulse revokes the sensor" "${S}" checkin --now
check "the sensor records that it is revoked" test -e "${STATE}/revoked"
sent="$(requests)"
expect 0 "a revoked sensor does not report" "${S}" checkin --now
check "nothing is sent" test "$(requests)" = "${sent}"
expect 1 "status says it is revoked" "${S}" status

kill "$(cat /m/ready)" 2>/dev/null
echo
echo "${pass} passed, ${fail} failed"
(( fail == 0 ))
