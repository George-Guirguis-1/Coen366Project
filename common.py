import ipaddress
import logging
import re
import socket
import sys
from pathlib import Path
from urllib.parse import quote, unquote

SERVER_UDP_PORT = 5000
SERVER_TCP_PORT = 6000
BUFFER_SIZE = 65507
TIMEOUT = 2.0
MAX_ATTEMPTS = 3
REPLY_CACHE_TTL = 30

ROLES = ("SUBSCRIBER", "PUBLISHER", "BOTH")
LOCATIONS = ("HALL", "EV", "JMSB", "LOYOLA", "SGW", "ALL")
CATEGORIES = ("FIRE", "SECURITY", "WEATHER", "POWER", "BUILDING", "GENERAL", "ALL")

SEVERITY = ("INFO", "WARNING", "CRITICAL")
STATUSES = ("SAFE", "NEED_HELP", "LEFT_AREA")

BASE_DIR = Path(__file__).resolve().parent
_TOKEN = re.compile(r"\[[^\]]*\]|\S+")
_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")


# Splits a message into fields; [a, b] lists stay one field.
def tokenize(msg):
    return _TOKEN.findall(msg)


# Formats a list as [A, B, C].
def fmt_list(items):
    return "[" + ", ".join(items) + "]"


# Reads a [A, B, C] field back into a list.
def parse_list(token):
    return [x.strip() for x in token.strip("[]").split(",") if x.strip()]


# Checks a user name is short and simple.
def valid_name(name):
    return bool(_NAME.match(name))


# Checks an IP address is valid.
def valid_ip(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


# Checks a port number is valid.
def valid_port(port):
    return port.isdigit() and 0 < int(port) < 65536


# Creates and binds a UDP socket.
def make_udp_socket(host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if hasattr(socket, "SIO_UDP_CONNRESET"):
        s.ioctl(socket.SIO_UDP_CONNRESET, False)
    s.bind((host, port))
    return s


# Creates a listening TCP socket.
def make_tcp_listener(host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if sys.platform != "win32":
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    s.listen()
    return s


# Receives one UDP datagram as text.
def udp_recv(sock):
    while True:
        try:
            data, addr = sock.recvfrom(BUFFER_SIZE)
            return data.decode("utf-8", "replace").strip(), addr
        except ConnectionResetError:
            continue


# Reads one TCP line without touching the file bytes after it.
def recv_line(conn, limit=65536):
    buf = bytearray()
    while len(buf) < limit:
        b = conn.recv(1)
        if not b:
            raise EOFError("Incomplete TCP header")
        if b == b"\n":
            return buf.decode("utf-8").rstrip("\r")
        buf += b
    raise ValueError("TCP header too long")


# Encodes text so spaces and symbols fit in one field.
def encode_field(value):
    return quote(value, safe="-_.~")


# Reverses encode_field.
def decode_field(value):
    return unquote(value, errors="strict")


# Checks a file name is a safe plain name (no folders or special names).
def valid_filename(name):
    return (bool(name) and len(name.encode("utf-8")) <= 240
            and name not in (".", "..", "NONE")
            and not name.endswith((".", " "))
            and not any(ord(ch) < 32 or ch in '<>:"/\\|?*' for ch in name)
            and not re.fullmatch(r"CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³]|CONIN\$|CONOUT\$", name.split(".")[0].rstrip().upper()))


# Finds this machine's IP on the network used to reach the server.
def local_ip(target="8.8.8.8", port=80):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((target, port))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


# Creates a logger that prints and writes to logs/.
def make_logger(name, filename):
    (BASE_DIR / "logs").mkdir(exist_ok=True)
    log = logging.getLogger(name)
    log.setLevel(logging.INFO)
    log.propagate = False
    fmt = logging.Formatter("%(asctime)s [%(name)s] %(message)s", "%Y-%m-%d %H:%M:%S")
    for h in (logging.StreamHandler(sys.stdout),
              logging.FileHandler(BASE_DIR / "logs" / filename, encoding="utf-8")):
        h.setFormatter(fmt)
        log.addHandler(h)
    return log


# True if a (location, category) subscription covers this incident.
def matches(sub, category, location):
    sub_loc, sub_cat = sub
    return sub_loc in (location, "ALL") and sub_cat in (category, "ALL")