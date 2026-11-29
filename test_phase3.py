import argparse
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common
import client
import server
from extras import Outbox, PriorityWorkers

TMP = Path(tempfile.mkdtemp(prefix="cenrs_test_"))
common.BASE_DIR = TMP
client.ATTACHMENT_DIR = TMP / "attachments"
client.DOWNLOAD_DIR = TMP / "downloads"
client.ATTACHMENT_DIR.mkdir()


# Waits until a condition becomes true or the timeout passes.
def until(cond, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.05)
    return cond()


class Net:
    # Starts a server on fresh ports with the given options.
    def __init__(self, state=None, **opts):
        args = dict(host="127.0.0.1", udp_port=0, tcp_port=0,
                    state=state or tempfile.mktemp(suffix=".json", dir=TMP), loss=0.0, workers=4, ack_timeout=0.4,
                    auth="off", credentials=str(TMP / "creds.json"), tls=False, smart_retx=False,
                    dashboard=None, dashboard_host="127.0.0.1")
        args.update(opts)
        self.args = argparse.Namespace(**args)
        self.server = server.EmergencyServer(self.args)
        self.udp, self.tcp = self.server.udp.getsockname()[1], self.server.tcp.getsockname()[1]
        threading.Thread(target=self.server.udp_loop, daemon=True).start()
        threading.Thread(target=self.server.tcp_loop, daemon=True).start()
        self.clients = []

    # Starts a client (not yet registered).
    def client(self, name, role, **opts):
        args = dict(server="127.0.0.1", server_port=self.udp, server_tcp_port=self.tcp, name=name, role=role,
                    ip="127.0.0.1", udp_port=0, tcp_port=0, loss=0.0,
                    password=None, tls=False, compress=False, share=False, retries=1)
        args.update(opts)
        c = client.Client(argparse.Namespace(**args))
        threading.Thread(target=c.udp_loop, daemon=True).start()
        threading.Thread(target=c.tcp_loop, daemon=True).start()
        self.clients.append(c)
        return c

    # Closes all sockets.
    def close(self):
        for c in self.clients:
            c.udp.close()
            c.tcp.close()
        self.server.udp.close()
        self.server.tcp.close()


# Reads one client's delivery status for an incident version (None if not recorded yet).
def delivery(s, inc, version, name):
    return s.store.data["deliveries"].get(inc, {}).get(version, {}).get(name)


# Publishes and returns the new incident ID.
def publish(pub, *args):
    before = set(pub.server_incidents())
    pub.cmd_publish(list(args))
    return sorted(set(pub.server_incidents()) - before)[-1]


class CoreTests(unittest.TestCase):
    # Starts a server with a publisher and two subscribers.
    def setUp(self):
        self.net = Net()
        s = self.net.server
        self.alice = self.net.client("Alice", "SUBSCRIBER")
        self.bob = self.net.client("Bob", "SUBSCRIBER")
        self.pub = self.net.client("Security", "PUBLISHER")
        for c in (self.alice, self.bob, self.pub):
            c.cmd_register([])
            c.server_incidents = lambda: list(s.incidents)
        self.alice.cmd_subscribe(["HALL", "FIRE"])
        self.bob.cmd_subscribe(["ALL", "ALL"])

    # Stops the network.
    def tearDown(self):
        self.net.close()

    # Full flow: alert, ACK, attachment, status, update, sync, close and ALL_CLEAR.
    def test_full_flow(self):
        s = self.net.server
        data = os.urandom(200_000)
        (client.ATTACHMENT_DIR / "Hall Map.pdf").write_bytes(data)
        inc = publish(self.pub, "FIRE", "HALL", "CRITICAL", "Fire Alarm", "Evacuate now", "Hall Map.pdf")
        self.assertTrue(until(lambda: s.store.data["deliveries"].get(inc, {}).get("1") == {"Alice": "ACKED", "Bob": "ACKED"}))
        self.assertIn(inc, self.alice.alerts)
        self.alice.cmd_download([inc, "Hall Map.pdf"])
        target = client.DOWNLOAD_DIR / "Alice" / inc / "Hall Map.pdf"
        self.assertTrue(until(lambda: target.exists() and target.read_bytes() == data))
        self.alice.cmd_status([inc, "SAFE"])
        self.assertEqual(s.store.data["status_reports"][f"{inc}|Alice"], "SAFE")
        self.pub.cmd_update([inc, "WARNING", "Fire controlled", "Stay outside"])
        self.assertTrue(until(lambda: self.alice.alerts[inc]["version"] == "2"))
        self.alice.alerts.clear()
        self.alice.cmd_sync([])
        self.assertEqual(self.alice.alerts[inc]["severity"], "WARNING")
        self.pub.cmd_close([inc, "Building reopened"])
        self.assertTrue(until(lambda: s.store.data["deliveries"].get(inc, {}).get("3") == {"Alice": "ACKED", "Bob": "ACKED"}))
        self.alice.cmd_status([inc, "SAFE"])
        self.assertEqual(s.incidents[inc]["status"], "CLOSED")

    # Subscription wildcard matching and INFO alerts without ACK.
    def test_matching_and_info(self):
        s = self.net.server
        inc = publish(self.pub, "WEATHER", "EV", "INFO", "Snow", "Careful")
        self.assertTrue(until(lambda: inc in self.bob.alerts))
        time.sleep(0.3)
        self.assertNotIn(inc, self.alice.alerts)
        self.assertNotIn(inc, s.store.data["deliveries"])

    # Error cases from section 4 return the right denial.
    def test_denials(self):
        self.assertEqual(self.alice.request("PUBLISH_ALERT", "FIRE", "HALL", "INFO", "a", "b", "NONE")[2], "Unauthorized_Role")
        stranger = self.net.client("Eve", "SUBSCRIBER")
        self.assertEqual(stranger.request("SUBSCRIBE", "HALL", "FIRE")[2], "Not_Registered")
        self.assertEqual(stranger.request("REGISTER", "Alice", "SUBSCRIBER", "127.0.0.1", "1", "2")[2], "Name_Already_Exists")
        self.assertEqual(stranger.request("REGISTER", "Eve", "KING", "127.0.0.1", "1", "2")[2], "Invalid_Role")
        self.assertEqual(self.alice.request("SUBSCRIBE", "HALL", "ALIENS")[2], "Invalid_Category")
        other = self.net.client("Other", "PUBLISHER")
        other.cmd_register([])
        inc = publish(self.pub, "FIRE", "HALL", "INFO", "x", "y")
        self.assertEqual(other.request("UPDATE_ALERT", inc, "INFO", "a", "b")[2], "Not_Incident_Owner")
        self.assertEqual(self.pub.request("UPDATE_ALERT", "INC999", "INFO", "a", "b")[2], "Unknown_Incident")
        self.assertEqual(self.alice.request("STATUS_REPORT", "INC999", "Alice", "SAFE")[2], "Unknown_Incident")
        self.assertEqual(self.alice.request("ATTACH_REQ", inc, "nope.pdf")[3], "No_Attachment")
        self.pub.cmd_close([inc, "done"])
        self.assertEqual(self.pub.request("UPDATE_ALERT", inc, "INFO", "a", "b")[2], "Incident_Closed")
        self.assertEqual(self.alice.request("STATUS_REPORT", inc, "Alice", "SAFE")[2], "Incident_Closed")
        self.assertEqual(self.alice.request("REGISTER", "Alice")[2], "Malformed_Request")

    # Lost alerts are retried 3 times then marked UNCONFIRMED; duplicates are re-ACKed but shown once.
    def test_retransmission_and_duplicates(self):
        s = self.net.server
        self.bob.loss = 1.0
        inc = publish(self.pub, "FIRE", "HALL", "CRITICAL", "x", "y")
        self.assertTrue(until(lambda: delivery(s, inc, "1", "Bob") == "UNCONFIRMED"))
        self.assertEqual(s.stats.snapshot()[f"{inc} v1"]["retransmissions"], 2)
        self.bob.loss = 0.0
        acks = []
        orig = self.alice.send
        self.alice.send = lambda m, a, attempt=1: (acks.append(m), orig(m, a, attempt))
        dup = s.alert_message("777", inc, s.incidents[inc])
        s.send(dup, tuple(s.users["Alice"]["seen"]))
        s.send(dup, tuple(s.users["Alice"]["seen"]))
        self.assertTrue(until(lambda: len([m for m in acks if m.startswith("ALERT_ACK 777")]) == 2))
        self.assertEqual(self.alice.latest[inc], 1)

    # A short or corrupted transfer is rejected with ATTACH_ERROR and no file is kept.
    def test_bad_transfers(self):
        for body, size, reason in ((b"abc", 10, "Incomplete_Transfer"), (b"abcdefghij", 10, "Checksum_Mismatch")):
            lst = socket.create_server(("127.0.0.1", 0))
            got = []

            def fake_peer():
                conn, _ = lst.accept()
                with conn:
                    t = common.tokenize(common.recv_line(conn))
                    conn.sendall(f"ATTACH_DATA {t[1]} {t[3]} {t[4]} {size} {'0' * 64}\n".encode() + body)
                    if reason == "Incomplete_Transfer":
                        conn.shutdown(socket.SHUT_WR)
                    got.append(common.recv_line(conn))

            threading.Thread(target=fake_peer, daemon=True).start()
            ok = self.alice.download_file("INC1", "x.bin", "127.0.0.1", lst.getsockname()[1], "Alice")
            self.assertFalse(ok)
            self.assertTrue(until(lambda: got))
            self.assertTrue(got[0].startswith("ATTACH_ERROR") and got[0].endswith(reason))
            self.assertFalse((client.DOWNLOAD_DIR / "Alice" / "INC1" / "x.bin").exists())
            lst.close()

    # Unreachable publisher endpoint fails cleanly.
    def test_unreachable_publisher(self):
        self.assertFalse(self.alice.download_file("INC1", "x.bin", "127.0.0.1", 1, "Alice"))

    # A restarted server recovers users, incidents, status reports and deliveries.
    def test_persistence(self):
        s = self.net.server
        inc = publish(self.pub, "FIRE", "HALL", "CRITICAL", "x", "y")
        until(lambda: delivery(s, inc, "1", "Alice") == "ACKED")
        self.alice.cmd_status([inc, "NEED_HELP"])
        again = Net(state=self.net.args.state)
        try:
            d = again.server.store.data
            self.assertEqual(set(d["users"]), {"Alice", "Bob", "Security"})
            self.assertEqual(d["users"]["Alice"]["subscriptions"], [["HALL", "FIRE"]])
            self.assertEqual(d["incidents"][inc]["status"], "ACTIVE")
            self.assertEqual(d["status_reports"][f"{inc}|Alice"], "NEED_HELP")
            self.assertIn(d["deliveries"][inc]["1"]["Alice"], ("ACKED", "UNCONFIRMED"))
        finally:
            again.close()


class BonusTests(unittest.TestCase):
    # Signed REGISTER: missing, wrong, replayed and correct passwords.
    def test_authentication(self):
        server.Credentials(str(TMP / "creds.json")).add("Security", "PUBLISHER", "s3cret")
        net = Net(auth="publishers")
        try:
            pub = net.client("Security", "PUBLISHER")
            self.assertEqual(pub.request("REGISTER", "Security", "PUBLISHER", "127.0.0.1", str(pub.udp_port), str(pub.tcp_port))[2], "Authentication_Required")
            pub.cmd_register(["Security", "PUBLISHER", "wrong"])
            self.assertFalse(pub.registered)
            pub.cmd_register(["Security", "BOTH", "s3cret"])
            self.assertFalse(pub.registered)
            pub.cmd_register(["Security", "PUBLISHER", "s3cret"])
            self.assertTrue(pub.registered)
            sub = net.client("Alice", "SUBSCRIBER")
            sub.cmd_register([])
            self.assertTrue(sub.registered)
            token = client.make_auth_token(client.derive_key("Security", "s3cret"), "Security", "PUBLISHER", "127.0.0.1", "1", "2")
            reasons = [net.server.creds.check(token, "Security", "PUBLISHER", "127.0.0.1", "1", "2") for _ in range(2)]
            self.assertEqual(reasons, [None, "Authentication_Replayed"])
        finally:
            net.close()

    # TLS on all TCP services: sync and file transfer work; a plain client cannot sync.
    def test_tls(self):
        net = Net(tls=True)
        try:
            s = net.server
            pub = net.client("Pub", "PUBLISHER", tls=True)
            sub = net.client("Sub", "SUBSCRIBER", tls=True)
            plain = net.client("Plain", "SUBSCRIBER")
            for c in (pub, sub, plain):
                c.cmd_register([])
                c.server_incidents = lambda: list(s.incidents)
            sub.cmd_subscribe(["ALL", "ALL"])
            plain.cmd_subscribe(["ALL", "ALL"])
            (client.ATTACHMENT_DIR / "tls.txt").write_bytes(b"secret map" * 1000)
            inc = publish(pub, "SECURITY", "EV", "WARNING", "a", "b", "tls.txt")
            sub.alerts.clear()
            sub.cmd_sync([])
            self.assertIn(inc, sub.alerts)
            plain.alerts.clear()
            plain.cmd_sync([])
            self.assertNotIn(inc, plain.alerts)
            self.assertTrue(sub.download_file(inc, "tls.txt", "127.0.0.1", pub.tcp_port, "Sub"))
        finally:
            net.close()

    # Compressed transfer, sharing a cached copy, and an alternate source when the publisher leaves.
    def test_compression_and_alternate_source(self):
        net = Net()
        try:
            s = net.server
            pub = net.client("Pub", "PUBLISHER")
            bob = net.client("Bob", "SUBSCRIBER", compress=True, share=True)
            carol = net.client("Carol", "SUBSCRIBER", compress=True)
            for c in (pub, bob, carol):
                c.cmd_register([])
                c.server_incidents = lambda: list(s.incidents)
            data = b"evacuation route " * 20000
            (client.ATTACHMENT_DIR / "route.txt").write_bytes(data)
            inc = publish(pub, "FIRE", "JMSB", "INFO", "a", "b", "route.txt")
            bob.download(inc, "route.txt")
            self.assertEqual((client.DOWNLOAD_DIR / "Bob" / inc / "route.txt").read_bytes(), data)
            self.assertEqual(s.incidents[inc]["sources"], ["Bob"])
            pub.cmd_deregister([])
            until(lambda: "Pub" not in s.users)
            carol.download(inc, "route.txt")
            self.assertEqual((client.DOWNLOAD_DIR / "Carol" / inc / "route.txt").read_bytes(), data)
        finally:
            net.close()

    # Higher-priority jobs and datagrams are handled first.
    def test_priority_queues(self):
        order = []
        gate = threading.Event()
        workers = PriorityWorkers(1, server.make_logger("T", "t.log"))
        workers.submit(0, gate.wait)
        for p in (2, 1, 0):
            workers.submit(p, order.append, p)
        gate.set()
        self.assertTrue(until(lambda: len(order) == 3))
        self.assertEqual(order, [0, 1, 2])
        sent = []
        hold = threading.Event()
        box = Outbox(lambda m, a: (hold.wait(), sent.append(m)))
        box.put(2, "first-info", None)
        time.sleep(0.1)
        box.put(2, "info", None)
        box.put(0, "critical", None)
        hold.set()
        self.assertTrue(until(lambda: len(sent) == 3))
        self.assertEqual(sent, ["first-info", "critical", "info"])

    # Late ACKs upgrade UNCONFIRMED, returning clients get redelivery, RTT is learned.
    def test_smart_retransmission(self):
        net = Net(smart_retx=True)
        try:
            s = net.server
            pub = net.client("Pub", "PUBLISHER")
            bob = net.client("Bob", "SUBSCRIBER")
            for c in (pub, bob):
                c.cmd_register([])
                c.server_incidents = lambda: list(s.incidents)
            bob.cmd_subscribe(["ALL", "ALL"])
            first = publish(pub, "POWER", "SGW", "CRITICAL", "a", "b")
            self.assertTrue(until(lambda: delivery(s, first, "1", "Bob") == "ACKED"))
            self.assertIn("Bob", s.retx.snapshot())
            bob.loss = 1.0
            inc = publish(pub, "FIRE", "HALL", "CRITICAL", "a", "b")
            self.assertTrue(until(lambda: delivery(s, inc, "1", "Bob") == "UNCONFIRMED", 15))
            rq = next(k for k, e in s.finished.items() if e["inc_id"] == inc)
            bob.loss = 0.0
            bob.send(f"ALERT_ACK {rq} {inc} 1 Bob", bob.server)
            self.assertTrue(until(lambda: delivery(s, inc, "1", "Bob") == "ACKED_LATE"))
            bob.loss = 1.0
            third = publish(pub, "FIRE", "EV", "CRITICAL", "c", "d")
            self.assertTrue(until(lambda: delivery(s, third, "1", "Bob") == "UNCONFIRMED", 15))
            bob.loss = 0.0
            bob.cmd_register([])
            self.assertTrue(until(lambda: delivery(s, third, "1", "Bob") == "ACKED"))
            self.assertIn(third, bob.alerts)
        finally:
            net.close()

    # The dashboard serves its page and a JSON state snapshot.
    def test_dashboard(self):
        with socket.create_server(("127.0.0.1", 0)) as probe:
            port = probe.getsockname()[1]
        net = Net(dashboard=port)
        try:
            pub = net.client("Pub", "PUBLISHER")
            pub.cmd_register([])
            pub.cmd_publish(["FIRE", "HALL", "CRITICAL", "Fire Alarm", "Go"])
            state = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state").read())
            self.assertEqual(list(state["incidents"].values())[0]["title"], "Fire Alarm")
            page = urllib.request.urlopen(f"http://127.0.0.1:{port}/").read().decode()
            self.assertIn("Campus map", page)
        finally:
            net.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
