import hashlib
import hmac
import itertools
import json
import queue
import random
import ssl
import subprocess
import sys
import threading
import time
import zlib
from pathlib import Path

from common import BASE_DIR, ROLES

CERT_DIR = BASE_DIR / "certs"
AUTH_WINDOW = 120
PRIORITY = {"CRITICAL": 0, "WARNING": 1, "INFO": 2}


# Turns a password into the shared key used to sign REGISTER requests.
def derive_key(name, password):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), f"CENRS:{name}".encode("utf-8"), 100_000)


# Builds the AUTH token a client appends to its REGISTER request.
def make_auth_token(key, name, role, ip, udp, tcp, ts=None):
    ts = str(int(ts if ts is not None else time.time()))
    mac = hmac.new(key, f"{name}|{role}|{ip}|{udp}|{tcp}|{ts}".encode("utf-8"), hashlib.sha256).hexdigest()
    return f"AUTH:{ts}:{mac}"


class Credentials:
    # Loads the server's list of known users and their allowed role.
    def __init__(self, path):
        self.path = Path(path)
        self.lock = threading.Lock()
        self.used = {}
        self.users = json.loads(self.path.read_text("utf-8")) if self.path.exists() else {}

    # Adds or replaces a user's password and allowed role.
    def add(self, name, role, password):
        if role not in ROLES:
            raise ValueError("role must be SUBSCRIBER, PUBLISHER or BOTH")
        self.users[name] = {"key": derive_key(name, password).hex(), "role": role}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.users, indent=2), "utf-8")

    # Checks a REGISTER token; returns None if fine or a denial reason.
    def check(self, token, name, role, ip, udp, tcp):
        entry = self.users.get(name)
        if not token:
            return "Authentication_Required"
        parts = token.split(":")
        if entry is None or len(parts) != 3 or parts[0] != "AUTH" or not parts[1].isdigit():
            return "Authentication_Failed"
        ts = int(parts[1])
        now = time.time()
        if abs(now - ts) > AUTH_WINDOW:
            return "Authentication_Expired"
        expected = make_auth_token(bytes.fromhex(entry["key"]), name, role, ip, udp, tcp, ts)
        if not hmac.compare_digest(expected, token):
            return "Authentication_Failed"
        with self.lock:
            self.used = {k: v for k, v in self.used.items() if now - v <= AUTH_WINDOW}
            if token in self.used:
                return "Authentication_Replayed"
            self.used[token] = now
        if entry["role"] != "BOTH" and entry["role"] != role:
            return "Unauthorized_Role"
        return None


# Creates the TLS context used by anything that accepts TCP connections.
def tls_server_context(cert_dir=CERT_DIR):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(Path(cert_dir) / "cenrs.crt", Path(cert_dir) / "cenrs.key")
    return ctx


# Creates the TLS context used to open TCP connections; trusts only the CENRS certificate.
def tls_client_context(cert_dir=CERT_DIR):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False
    ctx.load_verify_locations(Path(cert_dir) / "cenrs.crt")
    return ctx


# Generates a new self-signed CENRS certificate with openssl.
def generate_cert(cert_dir=CERT_DIR):
    Path(cert_dir).mkdir(exist_ok=True)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "365",
                    "-keyout", str(Path(cert_dir) / "cenrs.key"), "-out", str(Path(cert_dir) / "cenrs.crt"),
                    "-subj", "/CN=CENRS"], check=True)


class PriorityWorkers:
    # Starts worker threads that always take the most urgent job first.
    def __init__(self, workers, log):
        self.jobs = queue.PriorityQueue()
        self.seq = itertools.count()
        self.log = log
        for _ in range(workers):
            threading.Thread(target=self.run, daemon=True).start()

    # Queues a job; lower priority numbers run first, ties run in arrival order.
    def submit(self, priority, fn, *args):
        self.jobs.put((priority, next(self.seq), fn, args))

    # Runs queued jobs forever.
    def run(self):
        while True:
            _, _, fn, args = self.jobs.get()
            try:
                fn(*args)
            except Exception:
                self.log.exception("Background job failed")

    # Number of jobs still waiting.
    def size(self):
        return self.jobs.qsize()


class Outbox:
    # Single sender thread that sends CRITICAL notifications before lower-priority ones.
    def __init__(self, send):
        self.items = queue.PriorityQueue()
        self.seq = itertools.count()
        self.send = send
        threading.Thread(target=self.run, daemon=True).start()

    # Queues a datagram; after_send runs once it actually leaves.
    def put(self, priority, msg, addr, after_send=None):
        self.items.put((priority, next(self.seq), msg, addr, after_send))

    # Sends queued datagrams forever.
    def run(self):
        while True:
            _, _, msg, addr, after_send = self.items.get()
            try:
                self.send(msg, addr)
            except OSError:
                pass
            if after_send:
                after_send()

    # Number of datagrams still waiting.
    def size(self):
        return self.items.qsize()


# Picks the priority of an incoming datagram (ACKs and CRITICAL work first).
def request_priority(tokens):
    cmd = tokens[0].upper()
    if cmd == "ALERT_ACK":
        return 0
    if cmd == "PUBLISH_ALERT" and len(tokens) > 4:
        return 1 + PRIORITY.get(tokens[4].upper(), 2)
    if cmd == "UPDATE_ALERT" and len(tokens) > 3:
        return 1 + PRIORITY.get(tokens[3].upper(), 2)
    if cmd == "CLOSE_ALERT" or (cmd == "STATUS_REPORT" and tokens[-1].upper() == "NEED_HELP"):
        return 1
    return 2


class RetransmitPolicy:
    # Keeps a smoothed round-trip time per client to pick ACK timeouts (RFC 6298 style).
    def __init__(self, base_timeout, adaptive):
        self.base = base_timeout
        self.adaptive = adaptive
        self.rtt = {}
        self.lock = threading.Lock()

    # Timeout to wait for an ACK from this client on this attempt.
    def timeout(self, name, attempt):
        if not self.adaptive:
            return self.base
        with self.lock:
            est = self.rtt.get(name)
        rto = self.base if est is None else min(max(est["srtt"] + 4 * est["rttvar"], 0.2), self.base * 4)
        backoff = rto * (2 ** (attempt - 1))
        return min(backoff * random.uniform(0.9, 1.1), 30.0)

    # Records an ACK time; only first-attempt ACKs count (Karn's rule).
    def sample(self, name, rtt, attempt):
        if attempt != 1:
            return
        with self.lock:
            est = self.rtt.get(name)
            if est is None:
                self.rtt[name] = {"srtt": rtt, "rttvar": rtt / 2}
            else:
                est["rttvar"] = 0.75 * est["rttvar"] + 0.25 * abs(est["srtt"] - rtt)
                est["srtt"] = 0.875 * est["srtt"] + 0.125 * rtt

    # Copy of the round-trip estimates for display.
    def snapshot(self):
        with self.lock:
            return {k: {"srtt_ms": round(v["srtt"] * 1000, 1),
                        "rto_ms": round((min(max(v["srtt"] + 4 * v["rttvar"], 0.2), self.base * 4) if self.adaptive else self.base) * 1000, 1)}
                    for k, v in self.rtt.items()}


class DeliveryStats:
    # Counts transmissions, retransmissions, ACKs and ACK delays per incident version.
    def __init__(self):
        self.lock = threading.Lock()
        self.data = {}

    # Returns the counter record for one incident version.
    def _rec(self, inc_id, version):
        return self.data.setdefault(f"{inc_id} v{version}", {"sent": 0, "retransmissions": 0, "acked": 0,
                                                               "late_acks": 0, "unconfirmed": 0, "ack_ms": []})

    # Notes one transmission of a reliable message.
    def sent(self, inc_id, version, attempt):
        with self.lock:
            r = self._rec(inc_id, version)
            r["sent"] += 1
            if attempt > 1:
                r["retransmissions"] += 1

    # Notes an ACK and how long it took.
    def acked(self, inc_id, version, delay, late=False):
        with self.lock:
            r = self._rec(inc_id, version)
            r["late_acks" if late else "acked"] += 1
            if late:
                r["unconfirmed"] = max(0, r["unconfirmed"] - 1)
            r["ack_ms"].append(round(delay * 1000, 1))

    # Notes a client that never acknowledged.
    def unconfirmed(self, inc_id, version):
        with self.lock:
            self._rec(inc_id, version)["unconfirmed"] += 1

    # Summary table for the console and the dashboard.
    def snapshot(self):
        with self.lock:
            out = {}
            for key, r in self.data.items():
                ms = r["ack_ms"]
                out[key] = {k: v for k, v in r.items() if k != "ack_ms"}
                out[key]["avg_ack_ms"] = round(sum(ms) / len(ms), 1) if ms else None
                out[key]["max_ack_ms"] = max(ms) if ms else None
            return out


# Compresses file bytes only when that actually makes them smaller.
def maybe_compress(data):
    packed = zlib.compress(data, 6)
    return (packed, True) if len(packed) < len(data) * 0.95 else (data, False)


# Decompresses received bytes without letting them grow past the size limit.
def safe_decompress(data, limit):
    d = zlib.decompressobj()
    out = d.decompress(data, limit + 1)
    if len(out) > limit or d.unconsumed_tail or not d.eof:
        raise ValueError("Decompressed data too large or incomplete")
    return out


if __name__ == "__main__":
    if sys.argv[1:] == ["gencert"]:
        generate_cert()
        print("Certificate written to", CERT_DIR)
    else:
        print("Usage: python extras.py gencert")
