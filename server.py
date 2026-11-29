import argparse
import json
import os
import random
import threading
import time
from pathlib import Path

from common import (BASE_DIR, CATEGORIES, LOCATIONS, REPLY_CACHE_TTL, ROLES, SERVER_TCP_PORT,
                    SERVER_UDP_PORT, SEVERITY, STATUSES, TIMEOUT, MAX_ATTEMPTS, fmt_list, local_ip, make_logger, make_tcp_listener,
                    make_udp_socket, recv_line, tokenize, udp_recv, valid_ip, valid_name,
                    valid_port, matches)
from extras import (PRIORITY, Credentials, DeliveryStats, Outbox, PriorityWorkers, RetransmitPolicy,
                    request_priority, tls_server_context)


class Store:
    # Loads the saved server state from disk (or starts empty).
    def __init__(self, path, log):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.data = {"users": {}}
        if self.path.exists():
            try:
                with open(self.path, encoding="utf-8") as f:
                    self.data.update(json.load(f))
            except (OSError, json.JSONDecodeError) as e:
                bad = self.path.with_suffix(".corrupt")
                os.replace(self.path, bad)
                log.info("State file unreadable (%s), moved to %s and starting empty", e, bad.name)

    # Writes the state to disk atomically.
    def save(self):
        with self.lock:
            tmp = self.path.with_suffix(".tmp")
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.data, f, indent=2)
            os.replace(tmp, self.path)


class EmergencyServer:
    # Sets up sockets, state, and the optional extra features.
    def __init__(self, args):
        self.log = make_logger("SERVER", "server.log")
        self.store = Store(args.state, self.log)
        self.users = self.store.data["users"]
        self.store.data.setdefault("incidents", {})
        self.store.data.setdefault("next_incident", 101)
        self.store.data.setdefault("next_rq", 1)
        self.incidents = self.store.data["incidents"]
        self.loss = args.loss
        self.udp = make_udp_socket(args.host, args.udp_port)
        self.tcp = make_tcp_listener(args.host, args.tcp_port)
        self.work = PriorityWorkers(args.workers, self.log)
        self.outbox = Outbox(self.send)
        self.replies = {}
        self.udp_handlers = {
            "REGISTER": self.on_register,
            "DE-REGISTER": self.on_deregister,
            "SUBSCRIBE": self.on_subscribe,
            "UNSUBSCRIBE": self.on_unsubscribe,
            "PUBLISH_ALERT": self.on_publish_alert,
            "UPDATE_ALERT": self.on_update_alert,
            "CLOSE_ALERT": self.on_close_alert,
            "STATUS_REPORT": self.on_status_report,
            "ALERT_ACK": self.on_alert_ack,
            "ATTACH_REQ": self.on_attach_req,
            "ATTACH_CACHED": self.on_attach_cached,
        }
        self.tcp_handlers = {"GET_ACTIVE_ALERTS": self.on_get_active_alerts,
                             "CHECK_ATTACHMENT": self.on_check_attachment}
        self.smart = args.smart_retx
        self.retx = RetransmitPolicy(args.ack_timeout, args.smart_retx)
        self.stats = DeliveryStats()
        self.awaiting = {}
        self.finished = {}
        self.source_turn = {}
        self.auth_mode = args.auth
        self.creds = Credentials(args.credentials) if args.auth != "off" else None
        self.tls = tls_server_context() if args.tls else None
        self.store.data.setdefault("deliveries", {})
        self.store.data.setdefault("status_reports", {})
        for versions in self.store.data["deliveries"].values():
            for recipients in versions.values():
                for name, status in recipients.items():
                    if status == "PENDING":
                        recipients[name] = "UNCONFIRMED"
        self.store.save()
        self.started = time.strftime("%Y-%m-%d %H:%M:%S")
        self.log.info("Emergency Server listening on UDP %s:%d and TCP %s:%d%s",
                      args.host, args.udp_port, args.host, args.tcp_port, " (TLS)" if self.tls else "")
        self.log.info("Clients on other computers connect with: --server %s", local_ip())
        self.log.info("Authentication: %s | Smart retransmission: %s", args.auth, "on" if self.smart else "off")
        self.log.info("Recovered %d user(s) from %s", len(self.users), self.store.path.name)
        if args.dashboard:
            from dashboard import start_dashboard
            start_dashboard(self, args.dashboard_host, args.dashboard)
            self.log.info("Dashboard at http://%s:%d", args.dashboard_host, args.dashboard)
        if self.users:
            self.print_users()

    # Gives each outgoing server notification a new RQ#.
    def next_rq(self):
        n = self.store.data["next_rq"]
        self.store.data["next_rq"] += 1
        return f"{n:02d}"

    # Sends one UDP datagram and logs it.
    def send(self, msg, addr):
        self.udp.sendto(msg.encode("utf-8"), addr)
        self.log.info("SEND -> %s:%d | %s", addr[0], addr[1], msg)

    # Receives UDP datagrams and queues them by urgency.
    def udp_loop(self):
        while True:
            try:
                msg, addr = udp_recv(self.udp)
            except OSError:
                break
            if self.loss and random.random() < self.loss:
                self.log.info("DROP <- %s:%d | %s (simulated loss)", addr[0], addr[1], msg)
                continue
            self.log.info("RECV <- %s:%d | %s", addr[0], addr[1], msg)
            t = tokenize(msg)
            if t:
                self.work.submit(request_priority(t), self.handle_datagram, msg, addr)

    # Runs the right handler for a request and sends its reply (re-sends cached replies for duplicates).
    def handle_datagram(self, msg, addr):
        t = tokenize(msg)
        if not t:
            return
        cmd = t[0].upper()
        handler = self.udp_handlers.get(cmd)
        if handler is None:
            self.log.info("Unknown command '%s' from %s:%d ignored", t[0], *addr)
            return
        if len(t) < 2:
            self.log.info("Malformed message (missing RQ#) from %s:%d ignored", *addr)
            return
        with self.store.lock:
            reply = None if cmd == "ATTACH_REQ" else self.cached_reply(addr, msg)
            if reply:
                self.log.info("Duplicate request RQ#%s from %s:%d, resending previous reply", t[1], *addr)
            else:
                try:
                    reply = handler(t, addr)
                except Exception:
                    self.log.exception("Error while handling: %s", msg)
                    return
                if reply and cmd != "ATTACH_REQ":
                    self.replies[(addr, msg)] = (reply, time.time())
        if reply:
            self.send(reply, addr)

    # Returns the earlier reply if this exact request was already answered recently.
    def cached_reply(self, addr, msg):
        now = time.time()
        for k in [k for k, (_, ts) in self.replies.items() if now - ts > REPLY_CACHE_TTL]:
            del self.replies[k]
        hit = self.replies.get((addr, msg))
        return hit[0] if hit else None

    # Drops cached replies for an endpoint that de-registered.
    def forget_replies(self, addr):
        for k in [k for k in self.replies if k[0] == addr]:
            del self.replies[k]

    # True if the datagram came from this user's registered endpoint.
    def owns(self, user, addr):
        return tuple(user["seen"]) == addr or (user["ip"], user["udp_port"]) == addr

    # Finds the registered user behind a UDP endpoint.
    def user_by_addr(self, addr):
        for name, user in self.users.items():
            if self.owns(user, addr):
                return name, user
        return None, None

    # Lists subscribers whose subscriptions match an incident.
    def find_recipients(self, incident):
        recipients = []
        for name, user in self.users.items():
            if user["role"] == "PUBLISHER":
                continue
            if any(matches(s, incident["category"], incident["location"]) for s in user["subscriptions"]):
                recipients.append((name, tuple(user["seen"])))
        return recipients

    # Sends a new incident as ALERT to every matching subscriber (2.4).
    def distribute(self, inc_id):
        with self.store.lock:
            inc = self.incidents.get(inc_id)
            if inc is None:
                return
            outgoing = []
            for name, addr in self.find_recipients(inc):
                if name not in inc.setdefault("recipients", []):
                    inc["recipients"].append(name)
                rq = self.next_rq()
                outgoing.append((rq, name, addr, self.alert_message(rq, inc_id, inc)))
                if inc["severity"] == "CRITICAL":
                    self.set_delivery(inc_id, inc["version"], name, "PENDING")
            severity, version = inc["severity"], inc["version"]
            self.store.save()
        if not outgoing:
            self.log.info("%s: no matching subscribers", inc_id)
        for rq, name, addr, msg in outgoing:
            if severity == "CRITICAL":
                self.send_reliable(rq, name, addr, msg, inc_id, version)
            else:
                self.outbox.put(PRIORITY[severity], msg, addr)

    # Builds an ALERT message for the incident's current state.
    def alert_message(self, rq, inc_id, inc):
        return (f"ALERT {rq} {inc_id} {inc['version']} {inc['category']} {inc['location']} "
                f"{inc['severity']} {inc['title']} {inc['description']} {inc['attachment']}")

    # Records the delivery state of one client for one incident version.
    def set_delivery(self, inc_id, version, name, status):
        d = self.store.data["deliveries"].setdefault(inc_id, {}).setdefault(str(version), {})
        d[name] = status

    # Sends a message that needs an ALERT_ACK and starts its retransmission timer (2.5).
    def send_reliable(self, rq, name, addr, msg, inc_id, version):
        with self.store.lock:
            self.awaiting[rq] = {"name": name, "addr": addr, "msg": msg, "inc_id": inc_id,
                                 "version": version, "attempt": 1}
        self.outbox.put(0, msg, addr, lambda: self.start_timer(rq))

    # Starts the ACK timer for the current attempt.
    def start_timer(self, rq):
        with self.store.lock:
            entry = self.awaiting.get(rq)
            if entry is None:
                return
            entry["sent_at"] = time.time()
            self.stats.sent(entry["inc_id"], entry["version"], entry["attempt"])
            timer = threading.Timer(self.retx.timeout(entry["name"], entry["attempt"]), self.on_ack_timeout, args=(rq,))
            timer.daemon = True
            entry["timer"] = timer
            timer.start()

    # Retransmits when no ACK came in time, or gives up after 3 attempts.
    def on_ack_timeout(self, rq):
        with self.store.lock:
            entry = self.awaiting.get(rq)
            if entry is None:
                return
            if entry["attempt"] >= MAX_ATTEMPTS:
                del self.awaiting[rq]
                self.set_delivery(entry["inc_id"], entry["version"], entry["name"], "UNCONFIRMED")
                self.store.save()
                self.stats.unconfirmed(entry["inc_id"], entry["version"])
                if self.smart:
                    self.finished[rq] = entry
                    while len(self.finished) > 1000:
                        self.finished.pop(next(iter(self.finished)))
                self.log.info("No ALERT_ACK from %s for %s v%s after %d attempts: UNCONFIRMED",
                              entry["name"], entry["inc_id"], entry["version"], MAX_ATTEMPTS)
                return
            entry["attempt"] += 1
            attempt = entry["attempt"]
        self.log.info("No ALERT_ACK for RQ#%s, retransmitting (attempt %d/%d)", rq, attempt, MAX_ATTEMPTS)
        self.outbox.put(0, entry["msg"], entry["addr"], lambda: self.start_timer(rq))

    # Records an ALERT_ACK and stops the matching timer.
    def on_alert_ack(self, t, addr):
        if len(t) != 5:
            self.log.info("Malformed ALERT_ACK ignored")
            return None
        rq, inc_id, name = t[1], t[2], t[-1]

        def valid(e):
            return e["inc_id"] == inc_id and e["name"] == name and str(e["version"]) == t[3] and e["addr"] == addr

        entry = self.awaiting.get(rq)
        if entry is None or not valid(entry):
            late = self.finished.get(rq)
            if late and valid(late):
                del self.finished[rq]
                self.set_delivery(inc_id, late["version"], name, "ACKED_LATE")
                self.store.save()
                self.stats.acked(inc_id, late["version"], time.time() - late["sent_at"], late=True)
                self.log.info("Late ALERT_ACK from %s for %s v%s: UNCONFIRMED -> ACKED_LATE", name, inc_id, t[3])
                return None
            self.log.info("Duplicate or unexpected ALERT_ACK RQ#%s from %s ignored", rq, name)
            return None
        del self.awaiting[rq]
        if entry.get("timer"):
            entry["timer"].cancel()
        delay = time.time() - entry.get("sent_at", time.time())
        self.retx.sample(name, delay, entry["attempt"])
        self.stats.acked(inc_id, entry["version"], delay)
        self.set_delivery(inc_id, entry["version"], name, "ACKED")
        self.store.save()
        self.log.info("%s acknowledged %s v%s (attempt %d, %.0f ms)", name, inc_id, entry["version"],
                      entry["attempt"], delay * 1000)
        return None

    # Handles REGISTER (2.1), with optional authentication.
    def on_register(self, t, addr):
        rq = t[1]
        deny = f"REGISTER-DENIED {rq} "
        if len(t) not in (7, 8):
            return deny + "Malformed_Request"
        _, _, name, role, ip, udp, tcp = t[:7]
        token = t[7] if len(t) == 8 else None
        role = role.upper()
        if not valid_name(name):
            return deny + "Invalid_Name"
        if role not in ROLES:
            return deny + "Invalid_Role"
        if not valid_ip(ip):
            return deny + "Invalid_IP_Address"
        if not (valid_port(udp) and valid_port(tcp)):
            return deny + "Invalid_Port"
        if self.creds and (self.auth_mode == "all" or role != "SUBSCRIBER" or token):
            reason = self.creds.check(token, name, role, ip, udp, tcp)
            if reason:
                self.log.info("Authentication of %s failed: %s", name, reason)
                return deny + reason
        udp, tcp = int(udp), int(tcp)
        old = self.users.get(name)
        same_peer = old and (tuple(old["seen"]) == addr or
                             (old["ip"], old["udp_port"], old["tcp_port"]) == (ip, udp, tcp))
        if old and not same_peer:
            return deny + "Name_Already_Exists"
        owner, _ = self.user_by_addr(addr)
        if owner and owner != name:
            return deny + "Endpoint_Already_Registered"
        subs = old["subscriptions"] if old and role != "PUBLISHER" else []
        self.users[name] = {"role": role, "ip": ip, "udp_port": udp, "tcp_port": tcp,
                            "seen": list(addr), "subscriptions": subs,
                            "authenticated": bool(self.creds and token),
                            "registered_at": time.strftime("%Y-%m-%d %H:%M:%S")}
        self.store.save()
        self.log.info("%s %s as %s%s", "Re-registered" if old else "Registered", name, role,
                      " (authenticated)" if self.users[name]["authenticated"] else "")
        if ip != addr[0]:
            self.log.info("Note: %s declared IP %s but its packets come from %s (NAT/other interface)",
                          name, ip, addr[0])
        self.print_users()
        if old and self.smart:
            self.work.submit(1, self.redeliver, name)
        return f"REGISTERED {rq} {fmt_list(LOCATIONS)} {fmt_list(CATEGORIES)}"

    # Re-sends unconfirmed CRITICAL alerts and ALL_CLEARs to a client that came back.
    def redeliver(self, name):
        with self.store.lock:
            user = self.users.get(name)
            if not user:
                return
            out = []
            for inc_id, inc in self.incidents.items():
                status = self.store.data["deliveries"].get(inc_id, {}).get(str(inc["version"]), {}).get(name)
                if status != "UNCONFIRMED":
                    continue
                rq = self.next_rq()
                if inc["status"] == "ACTIVE":
                    msg = self.alert_message(rq, inc_id, inc)
                else:
                    msg = f"ALL_CLEAR {rq} {inc_id} {inc['version']} {inc['close_reason']}"
                self.set_delivery(inc_id, inc["version"], name, "PENDING")
                out.append((rq, msg, inc_id, inc["version"]))
            self.store.save()
            addr = tuple(user["seen"])
        for rq, msg, inc_id, version in out:
            self.log.info("Redelivering unconfirmed %s v%s to %s", inc_id, version, name)
            self.send_reliable(rq, name, addr, msg, inc_id, version)

    # Handles DE-REGISTER (no reply, unknown names ignored).
    def on_deregister(self, t, addr):
        if len(t) != 3:
            self.log.info("Malformed DE-REGISTER ignored")
            return None
        name = t[2]
        user = self.users.get(name)
        if user is None:
            self.log.info("DE-REGISTER for unknown user '%s' ignored", name)
        elif not self.owns(user, addr):
            self.log.info("DE-REGISTER for '%s' from %s:%d (not its endpoint) ignored", name, *addr)
        else:
            del self.users[name]
            self.store.save()
            self.forget_replies(addr)
            self.log.info("De-registered %s", name)
            self.print_users()
        return None

    # Shared checks for SUBSCRIBE and UNSUBSCRIBE.
    def check_subscription(self, t, addr, deny):
        if len(t) != 4:
            return None, None, deny + "Malformed_Request"
        name, user = self.user_by_addr(addr)
        if user is None:
            return None, None, deny + "Not_Registered"
        if user["role"] == "PUBLISHER":
            return None, None, deny + "Unauthorized_Role"
        loc, cat = t[2].upper(), t[3].upper()
        if loc not in LOCATIONS:
            return None, None, deny + "Invalid_Location"
        if cat not in CATEGORIES:
            return None, None, deny + "Invalid_Category"
        return name, [loc, cat], None

    # Handles SUBSCRIBE (2.2).
    def on_subscribe(self, t, addr):
        rq = t[1]
        name, sub, denied = self.check_subscription(t, addr, f"SUBSCRIPTION-DENIED {rq} ")
        if denied:
            return denied
        subs = self.users[name]["subscriptions"]
        if sub not in subs:
            subs.append(sub)
            self.store.save()
        self.log.info("%s subscribed to %s/%s", name, *sub)
        self.print_users()
        return f"SUBSCRIBED {rq}"

    # Handles UNSUBSCRIBE (2.2).
    def on_unsubscribe(self, t, addr):
        rq = t[1]
        name, sub, denied = self.check_subscription(t, addr, f"UNSUBSCRIPTION-DENIED {rq} ")
        if denied:
            return denied
        subs = self.users[name]["subscriptions"]
        if sub not in subs:
            return f"UNSUBSCRIPTION-DENIED {rq} Not_Subscribed"
        subs.remove(sub)
        self.store.save()
        self.log.info("%s unsubscribed from %s/%s", name, *sub)
        self.print_users()
        return f"UNSUBSCRIBED {rq}"

    # Handles PUBLISH_ALERT and creates a new incident (2.3).
    def on_publish_alert(self, t, addr):
        rq = t[1]
        deny = f"ALERT_DENIED {rq} "
        if len(t) != 8:
            return deny + "Malformed_Request"
        _, _, category, location, severity, title, description, attachment = t
        category, location, severity = category.upper(), location.upper(), severity.upper()
        name, user = self.user_by_addr(addr)
        if user is None:
            return deny + "Not_Registered"
        if user["role"] not in ("PUBLISHER", "BOTH"):
            return deny + "Unauthorized_Role"
        if category not in CATEGORIES:
            return deny + "Invalid_Category"
        if location not in LOCATIONS:
            return deny + "Invalid_Location"
        if severity not in SEVERITY:
            return deny + "Invalid_Severity"
        inc_id = f"INC{self.store.data['next_incident']}"
        self.store.data["next_incident"] += 1
        self.incidents[inc_id] = {
            "publisher": name, "category": category, "location": location, "severity": severity,
            "title": title, "description": description, "attachment": attachment,
            "version": 1, "status": "ACTIVE", "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        self.store.save()
        self.log.info("%s published %s: %s at %s, %s, %s", name, inc_id, category, location, severity, title)
        self.work.submit(PRIORITY[severity], self.distribute, inc_id)
        return f"ALERT_ACCEPTED {rq} {inc_id}"

    # Shared checks for UPDATE_ALERT and CLOSE_ALERT: returns (name, incident, None) or a denial reason.
    def check_owner(self, incident_id, addr):
        name, user = self.user_by_addr(addr)
        if user is None:
            return None, None, "Not_Registered"
        incident = self.incidents.get(incident_id)
        if incident is None:
            return None, None, "Unknown_Incident"
        if incident["status"] != "ACTIVE":
            return None, None, "Incident_Closed"
        if incident["publisher"] != name:
            return None, None, "Not_Incident_Owner"
        return name, incident, None

    # Handles UPDATE_ALERT from the incident's publisher (2.6).
    def on_update_alert(self, t, addr):
        rq = t[1]
        deny = f"UPDATE_DENIED {rq} "
        if len(t) != 6:
            return deny + "Malformed_Message"
        incident_id, severity, title, description = t[2].upper(), t[3].upper(), t[4], t[5]
        name, incident, reason = self.check_owner(incident_id, addr)
        if reason:
            return deny + reason
        if severity not in SEVERITY:
            return deny + "Invalid_Severity"
        incident.update(severity=severity, title=title, description=description, version=incident["version"] + 1)
        self.store.save()
        self.log.info("%s updated %s, new version %d (%s)", name, incident_id, incident["version"], severity)
        self.work.submit(PRIORITY[severity], self.send_update, incident_id)
        return f"ALERT_UPDATED {rq} {incident_id} {incident['version']}"

    # Sends ALERT_UPDATE to matching subscribers.
    def send_update(self, incident_id):
        with self.store.lock:
            incident = self.incidents[incident_id]
            version, severity = incident["version"], incident["severity"]
            messages = []
            for name, addr in self.find_recipients(incident):
                if name not in incident.setdefault("recipients", []):
                    incident["recipients"].append(name)
                rq = self.next_rq()
                msg = (f"ALERT_UPDATE {rq} {incident_id} {version} {severity} "
                       f"{incident['title']} {incident['description']}")
                messages.append((rq, name, addr, msg))
                if severity == "CRITICAL":
                    self.set_delivery(incident_id, version, name, "PENDING")
            self.store.save()
        if not messages:
            self.log.info("%s: no matching subscribers for the update", incident_id)
        for rq, name, addr, msg in messages:
            if severity == "CRITICAL":
                self.send_reliable(rq, name, addr, msg, incident_id, version)
            else:
                self.outbox.put(PRIORITY[severity], msg, addr)

    # Handles CLOSE_ALERT from the incident's publisher (2.7).
    def on_close_alert(self, t, addr):
        rq = t[1]
        deny = f"CLOSE_DENIED {rq} "
        if len(t) != 4:
            return deny + "Malformed_Message"
        incident_id, reason = t[2].upper(), t[3]
        name, incident, denied = self.check_owner(incident_id, addr)
        if denied:
            return deny + denied
        incident.update(status="CLOSED", version=incident["version"] + 1, close_reason=reason)
        self.store.save()
        self.log.info("%s closed %s, new version %d (%s)", name, incident_id, incident["version"], reason)
        self.work.submit(0, self.send_all_clear, incident_id)
        return f"ALERT_CLOSED {rq} {incident_id}"

    # Sends ALL_CLEAR (always reliable) to everyone who got or matches the incident.
    def send_all_clear(self, incident_id):
        with self.store.lock:
            incident = self.incidents[incident_id]
            version = incident["version"]
            recipients = dict(self.find_recipients(incident))
            prior = set(incident.get("recipients", []))
            for deliveries in self.store.data["deliveries"].get(incident_id, {}).values():
                prior.update(deliveries)
            for name in prior:
                user = self.users.get(name)
                if user and user["role"] != "PUBLISHER":
                    recipients[name] = tuple(user["seen"])
            messages = []
            for name, addr in recipients.items():
                rq = self.next_rq()
                messages.append((rq, name, addr, f"ALL_CLEAR {rq} {incident_id} {version} {incident['close_reason']}"))
                self.set_delivery(incident_id, version, name, "PENDING")
            self.store.save()
        if not messages:
            self.log.info("%s: no matching subscribers for ALL_CLEAR", incident_id)
        for rq, name, addr, msg in messages:
            self.send_reliable(rq, name, addr, msg, incident_id, version)

    # Handles STATUS_REPORT and keeps the latest status per user and incident (2.8).
    def on_status_report(self, t, addr):
        rq = t[1]
        reject = f"STATUS_REJECTED {rq} "
        if len(t) != 5:
            return reject + "Malformed_Message"
        incident_id, name, status = t[2].upper(), t[3], t[4].upper()
        sender_name, user = self.user_by_addr(addr)
        if user is None or sender_name != name:
            return reject + "Not_Registered"
        if user["role"] == "PUBLISHER":
            return reject + "Unauthorized_Role"
        incident = self.incidents.get(incident_id)
        if incident is None:
            return reject + "Unknown_Incident"
        if incident["status"] != "ACTIVE":
            return reject + "Incident_Closed"
        if status not in STATUSES:
            return reject + "Invalid_Status"
        self.store.data["status_reports"][incident_id + "|" + name] = status
        self.store.save()
        self.log.info("%s reported %s for %s", name, status, incident_id)
        return f"STATUS_RECORDED {rq}"

    # Registered peers that can currently serve an incident's attachment (publisher, then cached copies).
    def attachment_sources(self, incident):
        out = []
        pub = self.users.get(incident["publisher"])
        if pub and pub["role"] in ("PUBLISHER", "BOTH"):
            out.append(incident["publisher"])
        out += [n for n in incident.get("sources", []) if n in self.users and n not in out]
        return out

    # Handles ATTACH_REQ and returns where the file can be downloaded (2.9.A).
    def on_attach_req(self, t, addr):
        rq = t[1]
        incident_id = t[2].upper() if len(t) > 2 else "UNKNOWN"
        deny = f"ATTACH_DENIED {rq} {incident_id} "
        if len(t) != 4:
            return deny + "Malformed_Request"
        file_name = t[3]
        name, user = self.user_by_addr(addr)
        if user is None:
            return deny + "Not_Registered"
        if user["role"] not in ("SUBSCRIBER", "BOTH"):
            return deny + "Unauthorized_Role"
        incident = self.incidents.get(incident_id)
        if incident is None:
            return deny + "Unknown_Incident"
        if incident["status"] != "ACTIVE":
            return deny + "Incident_Closed"
        if incident["attachment"] == "NONE":
            return deny + "No_Attachment"
        if incident["attachment"] != file_name:
            return deny + "Attachment_Mismatch"
        sources = [s for s in self.attachment_sources(incident) if s != name]
        if not sources:
            return deny + "Publisher_Unavailable"
        turn = self.source_turn.get(incident_id, 0)
        self.source_turn[incident_id] = turn + 1
        source = sources[turn % len(sources)]
        peer = self.users[source]
        self.log.info("%s requested %s for %s from %s%s", name, file_name, incident_id, source,
                      "" if source == incident["publisher"] else " (alternate source)")
        return f"ATTACH_INFO {rq} {incident_id} {source} {peer['ip']} {peer['tcp_port']} {file_name}"

    # Extension: a subscriber announces it holds a verified copy it can share with other peers.
    def on_attach_cached(self, t, addr):
        rq = t[1]
        deny = f"CACHE_DENIED {rq} "
        if len(t) != 4:
            return deny + "Malformed_Request"
        name, user = self.user_by_addr(addr)
        if user is None:
            return deny + "Not_Registered"
        incident_id = t[2].upper()
        incident = self.incidents.get(incident_id)
        if incident is None or incident["status"] != "ACTIVE":
            return deny + "Unknown_Incident"
        if incident["attachment"] != t[3]:
            return deny + "Attachment_Mismatch"
        if name != incident["publisher"] and name not in incident.setdefault("sources", []):
            incident["sources"].append(name)
            self.store.save()
            self.log.info("%s can now serve %s for %s", name, t[3], incident_id)
        return f"CACHE_RECORDED {rq}"

    # Sends one newline-terminated TCP line and logs it.
    def tcp_send(self, conn, message):
        conn.sendall((message + "\n").encode("utf-8"))
        self.log.info("TCP SEND | %s", message)

    # With authentication on, checks that a TCP request comes from the named user's machine.
    def tcp_ip_ok(self, user, addr):
        return not self.creds or addr[0] in (user["ip"], user["seen"][0])

    # Handles GET_ACTIVE_ALERTS: sends matching active incidents over TCP (2.10).
    def on_get_active_alerts(self, t, conn, addr):
        rq = t[1] if len(t) > 1 else "UNKNOWN"
        try:
            with self.store.lock:
                user = self.users.get(t[2]) if len(t) == 3 else None
                reason = ("Malformed_Request" if len(t) != 3 else
                          "Not_Registered" if user is None else
                          "Unauthorized_Role" if user["role"] == "PUBLISHER" else
                          "Address_Mismatch" if not self.tcp_ip_ok(user, addr) else None)
                records = []
                if not reason:
                    fields = ("version", "category", "location", "severity", "status",
                              "title", "description", "attachment")
                    for key, inc in self.incidents.items():
                        if inc["status"] == "ACTIVE" and any(matches(sub, inc["category"], inc["location"]) for sub in user["subscriptions"]):
                            records.append(dict(incident_id=key, **{f: inc[f] for f in fields}))
            if reason:
                self.tcp_send(conn, f"ACTIVE_ALERTS_DENIED {rq} {reason}")
                return
            self.tcp_send(conn, f"ACTIVE_ALERTS {rq} {len(records)}")
            for record in records:
                self.tcp_send(conn, json.dumps(record, ensure_ascii=True))
        except OSError as e:
            self.log.info("Sync failed: %s", e)

    # Extension: a peer asks whether it may serve a file to a subscriber (as owner or cached copy).
    def on_check_attachment(self, t, conn, addr):
        rq = t[1] if len(t) > 1 else "UNKNOWN"
        reason, kind = "Malformed_Request", ""
        if len(t) == 6:
            _, _, holder, subscriber, incident_id, filename = t
            with self.store.lock:
                owner = self.users.get(holder)
                peer = self.users.get(subscriber)
                inc = self.incidents.get(incident_id)
                is_owner = bool(inc and owner and inc["publisher"] == holder and owner["role"] in ("PUBLISHER", "BOTH"))
                is_cache = bool(inc and owner and holder in inc.get("sources", []))
                if not owner or (inc and inc["publisher"] == holder and not is_owner and not is_cache):
                    reason = "Publisher_Unavailable"
                elif not self.tcp_ip_ok(owner, addr):
                    reason = "Address_Mismatch"
                elif not peer or peer["role"] not in ("SUBSCRIBER", "BOTH"):
                    reason = "Subscriber_Not_Registered"
                elif not (is_owner or is_cache):
                    reason = "Unknown_Incident_Or_Attachment"
                elif inc["status"] != "ACTIVE":
                    reason = "Incident_Closed"
                elif filename == "NONE" or inc["attachment"] != filename:
                    reason = "Attachment_Mismatch"
                else:
                    reason, kind = None, "" if is_owner else " CACHED"
        try:
            self.tcp_send(conn, f"CHECK_DENIED {rq} {reason}" if reason else f"CHECK_OK {rq}{kind}")
        except OSError as e:
            self.log.info("Attachment validation failed: %s", e)

    # Accepts TCP connections, one thread each.
    def tcp_loop(self):
        while True:
            try:
                conn, addr = self.tcp.accept()
            except OSError:
                break
            threading.Thread(target=self.handle_tcp, args=(conn, addr), daemon=True).start()

    # Reads one TCP request line (after the TLS handshake if enabled) and runs its handler.
    def handle_tcp(self, conn, addr):
        try:
            conn.settimeout(10)
            if self.tls:
                conn = self.tls.wrap_socket(conn, server_side=True)
            msg = recv_line(conn)
        except (OSError, EOFError, ValueError) as e:
            self.log.info("TCP connection from %s:%d dropped: %s", addr[0], addr[1], e)
            conn.close()
            return
        with conn:
            self.log.info("TCP RECV <- %s:%d | %s", addr[0], addr[1], msg)
            t = tokenize(msg)
            handler = self.tcp_handlers.get(t[0].upper()) if t else None
            if handler:
                handler(t, conn, addr)
            else:
                self.log.info("Unsupported TCP request, connection closed")

    # Prints the registered users table.
    def print_users(self):
        with self.store.lock:
            lines = [f"Registered users ({len(self.users)}):"]
            for name, u in sorted(self.users.items()):
                subs = ", ".join(f"{l}/{c}" for l, c in u["subscriptions"]) or "-"
                lines.append(f"    {name:<14} {u['role']:<10} {u['ip']}:{u['udp_port']}/{u['tcp_port']:<6}"
                             f" seen {u['seen'][0]}:{u['seen'][1]:<6} subs: {subs}")
        self.log.info("\n".join(lines))

    # Prints delivery statistics and round-trip estimates.
    def print_stats(self):
        lines = ["Delivery statistics:"]
        for key, s in sorted(self.stats.snapshot().items()):
            lines.append(f"    {key:<12} sent {s['sent']:<3} retx {s['retransmissions']:<3} acked {s['acked']:<3}"
                         f" late {s['late_acks']:<3} unconfirmed {s['unconfirmed']:<3} avg ACK {s['avg_ack_ms']} ms")
        for name, r in sorted(self.retx.snapshot().items()):
            lines.append(f"    RTT {name:<14} smoothed {r['srtt_ms']} ms, timeout {r['rto_ms']} ms")
        lines.append(f"    Queued jobs {self.work.size()}, queued datagrams {self.outbox.size()}")
        self.log.info("\n".join(lines))

    # Starts the network threads and reads console commands.
    def run(self):
        threading.Thread(target=self.udp_loop, daemon=True).start()
        threading.Thread(target=self.tcp_loop, daemon=True).start()
        try:
            while True:
                try:
                    cmd = input().strip().lower()
                except EOFError:
                    while True:
                        time.sleep(1)
                if cmd == "users":
                    self.print_users()
                elif cmd == "stats":
                    self.print_stats()
                elif cmd in ("quit", "exit"):
                    break
                elif cmd:
                    print("Commands: users, stats, quit")
        except KeyboardInterrupt:
            pass
        self.log.info("Server shutting down")
        self.udp.close()
        self.tcp.close()


# Parses command-line options and starts the server.
def main():
    p = argparse.ArgumentParser(description="CENRS Emergency Server")
    p.add_argument("--host", default="0.0.0.0", help="interface to bind (0.0.0.0 = all)")
    p.add_argument("--udp-port", type=int, default=SERVER_UDP_PORT)
    p.add_argument("--tcp-port", type=int, default=SERVER_TCP_PORT)
    p.add_argument("--state", default=str(BASE_DIR / "data" / "server_state.json"))
    p.add_argument("--loss", type=float, default=0.0, help="simulated UDP loss rate, 0..1")
    p.add_argument("--workers", type=int, default=16)
    p.add_argument("--ack-timeout", type=float, default=TIMEOUT, help="seconds to wait for ALERT_ACK")
    p.add_argument("--auth", choices=("off", "publishers", "all"), default="off",
                   help="require a signed REGISTER for publishers only, or for everyone")
    p.add_argument("--credentials", default=str(BASE_DIR / "data" / "credentials.json"))
    p.add_argument("--add-user", nargs=3, metavar=("NAME", "ROLE", "PASSWORD"),
                   help="add a user to the credentials file and exit")
    p.add_argument("--tls", action="store_true", help="use TLS for TCP services (needs certs/)")
    p.add_argument("--smart-retx", action="store_true",
                   help="adaptive ACK timeouts with backoff, late ACKs, redelivery on re-register")
    p.add_argument("--dashboard", type=int, metavar="PORT", help="serve the web dashboard on this port")
    p.add_argument("--dashboard-host", default="127.0.0.1")
    args = p.parse_args()
    if args.add_user:
        name, role, password = args.add_user
        Credentials(args.credentials).add(name, role.upper(), password)
        print(f"Added {name} ({role.upper()}) to {args.credentials}")
        return
    EmergencyServer(args).run()


if __name__ == "__main__":
    main()
