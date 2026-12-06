#!/usr/bin/python3 -I
"""
UK Cyber Defence - a stand-in for Pulse's sensor interface, for tests.

Usage: pulse-mock.py --dir DIR --port PORT --cert CERT --key KEY

Implements sections 6 and 7 of the Pulse network sensors module
specification as a sensor sees them: enrolment with a one-time code and
signed check-ins, with the checks in the order section 7.1 gives. It keeps
its state in files so that a test can read and steer it:

  DIR/sensors.json     the sensor records; a test writes the first ones:
                       [{"name": "...", "client": "...", "code_sha256": "..."}]
  DIR/requests.jsonl   one line for each request, accepted or not
  DIR/control.json     optional, read at every request:
                       {"revoke": true, "checkin_interval_s": 900,
                        "clock_offset": 1000, "redirect": "https://..."}

It is for tests only: one thread, no rate limits, state in plain files. It
is also the nearest thing to a reference for the Pulse side until Pulse
has its own.
"""

import base64
import hashlib
import http.server
import json
import os
import re
import secrets
import ssl
import subprocess
import sys
import tempfile
import time

ALPHABET = "ABCDEFGHJKMNPQRSTVWXYZ23456789"
SPKI = bytes.fromhex("302a300506032b6570032100")
LIMIT = 256 * 1024
DIR = ""


def load(name, default):
    try:
        with open(os.path.join(DIR, name), encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return default


def save(name, value):
    path = os.path.join(DIR, name)
    with open(path + ".new", "w", encoding="utf-8") as handle:
        json.dump(value, handle, indent=1)
    os.replace(path + ".new", path)


def note(entry):
    with open(os.path.join(DIR, "requests.jsonl"), "a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, sort_keys=True) + "\n")


def verify(public_key, message, signature):
    """True if the Ed25519 signature of the message verifies under the 32-byte public key."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    with tempfile.TemporaryDirectory() as tmp:
        for name, data in (("pub.der", SPKI + public_key), ("msg", message), ("sig", signature)):
            with open(os.path.join(tmp, name), "wb") as handle:
                handle.write(data)
        done = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", os.path.join(tmp, "pub.der"),
                               "-keyform", "DER", "-rawin", "-in", os.path.join(tmp, "msg"),
                               "-sigfile", os.path.join(tmp, "sig")],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    return done.returncode == 0


def b64(text, length):
    try:
        raw = base64.b64decode(text, validate=True)
    except (ValueError, TypeError):
        return b""
    return raw if len(raw) == length else b""


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "pulse-mock"
    protocol_version = "HTTP/1.1"
    nonces = set()

    def log_message(self, *args):
        pass

    def answer(self, status, body, extra=None):
        raw = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)
        self.close_connection = True

    def refuse(self, status, code, entry, **more):
        entry["result"] = code
        note(entry)
        self.answer(status, dict({"error": {"code": code, "message": code}}, **more))

    def do_POST(self):
        control = load("control.json", {})
        now = int(time.time()) + int(control.get("clock_offset", 0))
        entry = {"path": self.path, "sensor_id": self.headers.get("X-Sensor-Id", ""),
                 "headers": {k: self.headers.get(k, "") for k in
                             ("X-Sensor-Id", "X-Sensor-Timestamp", "X-Sensor-Nonce", "X-Sensor-Signature")}}
        if control.get("redirect"):
            entry["result"] = "redirected"
            note(entry)
            self.send_response(302)
            self.send_header("Location", control["redirect"])
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if length < 0 or length > LIMIT:
            # Take what was sent (within reason) so that the sender reads the answer.
            remaining = min(max(length, 0), 4 * 1024 * 1024)
            while remaining > 0:
                chunk = self.rfile.read(min(65536, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
            return self.refuse(413, "too_large", entry)
        raw = self.rfile.read(length)
        entry["body_b64"] = base64.b64encode(raw).decode("ascii")
        if "?" in self.path or self.path not in ("/api/v1/sensor/enrol", "/api/v1/sensor/checkin"):
            return self.refuse(404, "not_found", entry)

        sensors = load("sensors.json", [])
        stamp, nonce = self.headers.get("X-Sensor-Timestamp", ""), self.headers.get("X-Sensor-Nonce", "")
        signature = b64(self.headers.get("X-Sensor-Signature", ""), 64)
        message = "\n".join(["PULSE-SENSOR-V1", "POST", self.path, stamp, nonce,
                             hashlib.sha256(raw).hexdigest()]).encode("ascii", "replace")
        try:
            body = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            body = None

        if self.path.endswith("/enrol"):
            return self.enrol(sensors, body, entry, stamp, nonce, signature, message, now)

        record = next((s for s in sensors if s.get("sensor_id") and s["sensor_id"] == entry["sensor_id"]), None)
        if record is None or record.get("status") not in ("active", "revoked"):
            return self.refuse(401, "unauthorised", entry)
        if control.get("revoke"):
            record["status"] = "revoked"
            record["public_key"] = ""
            save("sensors.json", sensors)
        if record["status"] != "active":
            return self.refuse(403, "revoked", entry)
        if not re.match(r"^[0-9]{1,12}$", stamp) or abs(int(stamp) - now) > 300:
            return self.refuse(401, "clock_skew", entry, server_time=now)
        if not re.match(r"^[A-Za-z0-9_-]{22}$", nonce) or not verify(b64(record["public_key"], 32), message, signature):
            return self.refuse(401, "unauthorised", entry)
        if (record["sensor_id"], nonce) in Handler.nonces:
            return self.refuse(401, "unauthorised", entry)
        Handler.nonces.add((record["sensor_id"], nonce))
        if (not isinstance(body, dict) or not isinstance(body.get("software"), dict) or
                not isinstance(body.get("config"), dict)):
            return self.refuse(400, "malformed", entry)
        entry["result"] = "ok"
        entry["body"] = body
        note(entry)
        record["last_seen_at"] = now
        record["last_checkin"] = body
        save("sensors.json", sensors)
        self.answer(200, {"server_time": now, "checkin_interval_s": int(control.get("checkin_interval_s", 300)),
                          "acknowledged_actions": [], "config": None})

    def enrol(self, sensors, body, entry, stamp, nonce, signature, message, now):
        if not isinstance(body, dict):
            return self.refuse(401, "unauthorised", entry)
        code = str(body.get("enrolment_code", ""))
        public_key = b64(str(body.get("public_key", "")), 32)
        named = next((s for s in sensors if s["name"] == body.get("sensor_name") and
                      s["client"].lower() == str(body.get("client", "")).lower()), None)
        good = (
            named is not None and named.get("code_sha256") and not named.get("code_used") and
            named.get("code_failures", 0) < 10 and
            len(code) == 16 and all(ch in ALPHABET for ch in code) and
            secrets.compare_digest(hashlib.sha256(code.encode()).hexdigest(), named["code_sha256"]) and
            re.match(r"^[0-9]{1,12}$", stamp) and abs(int(stamp) - now) <= 300 and
            re.match(r"^[A-Za-z0-9_-]{22}$", nonce) and public_key and
            verify(public_key, message, signature) and isinstance(body.get("settings"), dict)
        )
        if not good:
            if named is not None:
                named["code_failures"] = named.get("code_failures", 0) + 1
                save("sensors.json", sensors)
            return self.refuse(401, "unauthorised", entry)
        named.update({"sensor_id": "sn_" + "".join(secrets.choice(ALPHABET) for _ in range(20)),
                      "public_key": base64.b64encode(public_key).decode("ascii"), "status": "active",
                      "code_used": True, "settings": body["settings"], "software": body.get("software")})
        save("sensors.json", sensors)
        entry["result"] = "enrolled"
        entry["sensor_id"] = named["sensor_id"]
        note(entry)
        self.answer(200, {"sensor_id": named["sensor_id"], "checkin_interval_s": 300})


def main(argv):
    global DIR
    args = dict(zip(argv[0::2], argv[1::2]))
    if set(args) != {"--dir", "--port", "--cert", "--key"}:
        sys.stderr.write(__doc__)
        return 2
    DIR = args["--dir"]
    server = http.server.HTTPServer(("127.0.0.1", int(args["--port"])), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(args["--cert"], args["--key"])
    server.socket = context.wrap_socket(server.socket, server_side=True)
    with open(os.path.join(DIR, "ready"), "w", encoding="ascii") as handle:
        handle.write("%d\n" % os.getpid())
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
