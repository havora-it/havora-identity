"""module/scripts/session-end: Authelia-Sitzungen einzelner Nutzer in Valkey beenden (identity#113).

Ein kleiner RESP-Server über einen Unix-Socket ersetzt Valkey (AUTH, SCAN,
GET, DEL); die Sitzungen sind wie bei Authelia 4.39 verschlüsselt
(AES-256-GCM, Schlüssel SHA-256 des session.secret, Nonce vorn).
"""
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import socket
import struct
import threading
from pathlib import Path

import pytest
import yaml
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = Path(__file__).resolve().parent.parent
SECRET = "geheimes-sitzungs-secret"


def load():
    loader = importlib.machinery.SourceFileLoader("session_end", str(ROOT / "module/scripts/session-end"))
    spec = importlib.util.spec_from_loader("session_end", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def blob(username, secret=SECRET):
    """Sitzung wie Authelia: msgpack {KV: {UserSession: bin(JSON)}}, verschlüsselt."""
    session = json.dumps({"CookieDomain": "muster.de", "Username": username, "DisplayName": "X",
                          "Groups": ["a"], "Emails": [], "KeepMeLoggedIn": False}, separators=(",", ":")).encode()
    plain = b"\x81\xa2KV\x81\xabUserSession\xc5" + struct.pack(">H", len(session)) + session
    nonce = os.urandom(12)
    return nonce + AESGCM(hashlib.sha256(secret.encode()).digest()).encrypt(nonce, plain, None)


class FakeValkey(threading.Thread):
    def __init__(self, path, data, user="identity", password="pw"):
        super().__init__(daemon=True)
        self.data, self.user, self.password = data, user, password
        self.commands = []
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(str(path))
        self.server.listen(4)
        # Zwischen den Durchgängen speichert eine laufende Anfrage ihre Sitzung erneut
        self.resave = None

    def run(self):
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            self.handle(conn)

    def handle(self, conn):
        f = conn.makefile("rb")
        authed = False
        while True:
            line = f.readline()
            if not line:
                return
            n = int(line[1:])
            args = []
            for _ in range(n):
                size = int(f.readline()[1:])
                args.append(f.read(size + 2)[:-2])
            cmd = args[0].decode().upper()
            self.commands.append(cmd)
            if cmd == "AUTH":
                authed = args[1:] == [self.user.encode(), self.password.encode()]
                conn.sendall(b"+OK\r\n" if authed else b"-WRONGPASS invalid username-password pair\r\n")
            elif not authed:
                conn.sendall(b"-NOAUTH Authentication required.\r\n")
            elif cmd == "SCAN":
                # zwei Seiten, damit der Cursor zählt
                pattern = args[3].decode().rstrip("*")
                keys = sorted(k for k in self.data if k.startswith(pattern))
                half = len(keys) // 2
                page, nxt = (keys[:half], b"7") if args[1] == b"0" else (keys[half:], b"0")
                out = b"*2\r\n$%d\r\n%s\r\n*%d\r\n" % (len(nxt), nxt, len(page))
                for k in page:
                    out += b"$%d\r\n%s\r\n" % (len(k), k.encode())
                conn.sendall(out)
            elif cmd == "GET":
                v = self.data.get(args[1].decode())
                conn.sendall(b"$-1\r\n" if v is None else b"$%d\r\n%s\r\n" % (len(v), v))
            elif cmd == "DEL":
                gone = self.data.pop(args[1].decode(), None) is not None
                conn.sendall(b":%d\r\n" % gone)
            else:
                conn.sendall(b"-ERR unknown command\r\n")

    def stop(self):
        self.server.close()


@pytest.fixture
def valkey(tmp_path):
    data = {"authelia-session:a1": blob("Ben.Beispiel"),
            "authelia-session:a2": blob("ben.beispiel"),
            "authelia-session:b1": blob("anna.muster"),
            "authelia-session:c1": blob("carl"),
            # ohne Anmeldung (Username leer), fremd verschlüsselt, leer, anderes Präfix
            "authelia-session:d1": blob(""),
            "authelia-session:d2": blob("ben.beispiel", secret="anderes"),
            "authelia-session:d3": b"",
            "chat:ben.beispiel": b"x"}
    server = FakeValkey(tmp_path / "valkey.sock", data)
    server.start()
    conf = tmp_path / "configuration.yml"
    conf.write_text(yaml.safe_dump({"session": {"name": "havora_session", "secret": SECRET, "redis": {
        "host": str(tmp_path / "valkey.sock"), "username": "identity", "password": "pw"}}}))
    yield server, conf
    server.stop()


def test_ends_only_sessions_of_named_users(valkey):
    server, conf = valkey
    mod = load()
    pauses = []
    result = mod.end_sessions(["ben.beispiel"], conf=mod.load_config(conf), pause=pauses.append)
    assert result == {"ended": {"ben.beispiel": 2}, "sessions": 7}
    assert sorted(server.data) == ["authelia-session:b1", "authelia-session:c1", "authelia-session:d1",
                                   "authelia-session:d2", "authelia-session:d3", "chat:ben.beispiel"]
    # zweiter Durchgang nach der Pause
    assert pauses == [mod.PAUSE] and server.commands.count("SCAN") == 4
    assert "KEYS" not in server.commands and "FLUSHDB" not in server.commands


def test_second_pass_catches_resaved_session(valkey):
    """Eine laufende Anfrage speichert ihre Sitzung nach dem ersten Durchgang erneut."""
    server, conf = valkey
    mod = load()

    def resave(_):
        server.data["authelia-session:a1"] = blob("ben.beispiel")

    result = mod.end_sessions(["ben.beispiel"], conf=mod.load_config(conf), pause=resave)
    assert result["ended"] == {"ben.beispiel": 3}
    assert "authelia-session:a1" not in server.data


def test_dry_run_deletes_nothing(valkey):
    server, conf = valkey
    mod = load()
    before = dict(server.data)
    result = mod.end_sessions(["ben.beispiel", "anna.muster", "niemand"], dry_run=True,
                              conf=mod.load_config(conf), pause=lambda _: pytest.fail("keine Pause"))
    assert result["ended"] == {"ben.beispiel": 2, "anna.muster": 1, "niemand": 0}
    assert server.data == before and "DEL" not in server.commands


def test_wrong_password_fails(valkey):
    server, conf = valkey
    mod = load()
    c = mod.load_config(conf)
    c["password"] = "falsch"
    with pytest.raises(mod.ValkeyError, match="WRONGPASS"):
        mod.end_sessions(["ben.beispiel"], conf=c)
    assert len(server.data) == 8


def test_main_output_and_errors(valkey, monkeypatch, capsys, tmp_path):
    server, conf = valkey
    mod = load()
    monkeypatch.setattr(mod, "CONFIG", str(conf))
    monkeypatch.setattr(mod, "PAUSE", 0)
    assert mod.main(["anna.muster"]) == 0
    assert json.loads(capsys.readouterr().out) == {"ended": {"anna.muster": 1}, "sessions": 7}
    # Konfiguration ohne Valkey bzw. Socket weg: Exit 1, Meldung auf stderr, nie Inhalte
    plain = tmp_path / "ohne.yml"
    plain.write_text(yaml.safe_dump({"session": {"secret": SECRET}}))
    monkeypatch.setattr(mod, "CONFIG", str(plain))
    assert mod.main(["anna.muster"]) == 1
    err = capsys.readouterr().err
    assert "session.redis" in err and SECRET not in err
    server.stop()
    monkeypatch.setattr(mod, "CONFIG", str(conf))
    os.unlink(tmp_path / "valkey.sock")
    assert mod.main(["anna.muster"]) == 1
    assert "Valkey" in capsys.readouterr().err


def test_session_user_ignores_garbage():
    mod = load()
    key = hashlib.sha256(SECRET.encode()).digest()
    assert mod.session_user(blob("ben.beispiel"), key) == "ben.beispiel"
    assert mod.session_user(None, key) is None
    assert mod.session_user(b"kurz", key) is None
    assert mod.session_user(os.urandom(64), key) is None
    nonce = os.urandom(12)
    ohne = nonce + AESGCM(key).encrypt(nonce, b"\x80", None)
    assert mod.session_user(ohne, key) is None
