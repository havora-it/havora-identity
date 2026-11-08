"""Healthcheck der Container havora-identity-invite (HTTP über den Unix-Socket) bzw. -helper (Argument helper)."""
import http.client
import json
import os
import socket
import sys

CONFIG = os.environ.get("HAVORA_INVITE_CONFIG", "/etc/havora-invite/config.json")


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def check_server():
    with open(CONFIG, encoding="utf-8") as f:
        listen = json.load(f).get("listen", "unix:/run/havora-invite-listen/invite.sock")
    if listen.startswith("unix:"):
        conn = UnixConnection(listen[len("unix:"):], 5)
    else:
        conn = http.client.HTTPConnection("127.0.0.1", int(listen.rpartition(":")[2]), timeout=5)
    try:
        conn.request("GET", "/health")
        r = conn.getresponse()
        return r.status == 200 and r.read() == b"ok"
    finally:
        conn.close()


try:
    if sys.argv[1:] == ["helper"]:
        sys.path.insert(0, "/opt/havora-invite")
        import invite_helper
        sys.exit(0 if invite_helper.call({"op": "ping"}, timeout=5).get("ok") else 1)
    sys.exit(0 if check_server() else 1)
except (OSError, ValueError, http.client.HTTPException):
    sys.exit(1)
