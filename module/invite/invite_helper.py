#!/usr/bin/python3
"""Privilegierter Helfer der Willkommensseite (Container havora-identity-invite-helper).

Rechtetrennung (Entscheidung Thorsten 2026-11-02): Die öffentliche Seite
(invite_server.py) hat keine Geheimnisse, keine Ablage und kein Verzeichnis
von Authelia. Sie spricht diesen Helfer nur über einen Unix-Socket an
(/run/havora-invite/helper.sock, Verzeichnis %h/invite-socket). Der Helfer
ist nicht über das Netz erreichbar; er prüft bei jeder Anfrage selbst:

- das Token (nur SHA-256 abgelegt, offen, nicht abgelaufen),
- das Konto (aktiv, dasselbe whenCreated, kein Admin- oder Dienstkonto),
- den Schritt: Passwort nur einmal (danach nur noch TOTP), TOTP nur nach
  dem Passwort und nur mit richtigem Code.

Er setzt genau das Passwort des eingeladenen Nutzers als Dienstkonto
havora-invite (eigenes Konto nur für Einladungen, Recht „Kennwort
zurücksetzen“ an normalen Nutzern, Deny-ACEs für Admins, scripts/reset-acl)
und importiert den TOTP mit authelia storage user totp import. Erst dann
ist der Link verbraucht.

Protokoll: je Verbindung eine JSON-Zeile hin, eine zurück.
  {"op": "open", "token": …}
  {"op": "password", "token": …, "password": …}
  {"op": "totp", "token": …, "secret": …, "code": …}
Antwort {"ok": true, …} bzw. {"ok": false, "error": "invalid|policy|unavailable|failed|code", "reason": …}.
"""
import base64
import datetime
import json
import os
import secrets
import signal
import socket
import socketserver
import sqlite3
import subprocess
import sys
import threading
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import invite_store  # noqa: E402
from invite_server import PolicyError, Unavailable, log, verify  # noqa: E402

CONFIG = Path(os.environ.get("HAVORA_INVITE_HELPER_CONFIG", "/etc/havora-invite/helper.json"))
RUN = Path(os.environ.get("HAVORA_INVITE_RUN", "/run/havora-invite"))
SOCKET = Path(os.environ.get("HAVORA_INVITE_SOCKET", "/run/havora-invite-socket/helper.sock"))
AUTHELIA = os.environ.get("HAVORA_INVITE_AUTHELIA", "/opt/authelia/app/authelia")
# Geschützte Gruppen und Konten (wie scripts/reset-acl)
PROTECTED_BUILTIN = {"S-1-5-32-544", "S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-550", "S-1-5-32-551",
                     "S-1-5-32-552"}
PROTECTED_GROUP_RIDS = {512, 516, 518, 519, 521, 526, 527}
PROTECTED_USER_RIDS = {500, 501, 502}
SERVICE_GROUP = "havora-service-accounts"
UF_ACCOUNTDISABLE = 0x2


class Directory:
    """LDAP gegen den DC im selben Pod als havora-authelia (Samba-Bibliotheken, SASL mit Signatur und
    Verschlüsselung über NTLM)."""

    def __init__(self, cfg):
        self.cfg = cfg["ldap"]
        RUN.mkdir(parents=True, exist_ok=True)
        conf = RUN / "smb.conf"
        for sub in ("private", "lock", "state", "cache"):
            (RUN / sub).mkdir(mode=0o700, exist_ok=True)
        conf.write_text("[global]\n"
                        f"\tworkgroup = {self.cfg['workgroup']}\n"
                        f"\trealm = {self.cfg['realm'].upper()}\n"
                        f"\tprivate dir = {RUN}/private\n\tlock dir = {RUN}/lock\n"
                        f"\tstate directory = {RUN}/state\n\tcache directory = {RUN}/cache\n"
                        "\tclient ldap sasl wrapping = seal\n")
        self.conf = conf

    def connect(self):
        import samba
        from samba.credentials import DONT_USE_KERBEROS, Credentials
        from samba.param import LoadParm
        lp = LoadParm()
        lp.load(str(self.conf))
        creds = Credentials()
        creds.guess(lp)
        creds.set_username(self.cfg["user"])
        creds.set_password(self.cfg["password"])
        creds.set_domain(self.cfg["workgroup"])
        creds.set_kerberos_state(DONT_USE_KERBEROS)
        try:
            return samba.Ldb(url=self.cfg["url"], lp=lp, credentials=creds)
        except Exception as e:  # ldb.LdbError: DC nicht erreichbar bzw. Anmeldung gescheitert
            raise Unavailable(f"LDAP: {e}") from e

    def account(self, user):
        """{dn, sam, when_created, display_name, mail, uac, sids, groups} oder None."""
        import ldb
        from samba.dcerpc import security
        from samba.ndr import ndr_unpack
        db = self.connect()
        safe = ldb.binary_encode(user)
        try:
            found = db.search(self.cfg["base_dn"], ldb.SCOPE_SUBTREE,
                              f"(&(sAMAccountType=805306368)(sAMAccountName={safe}))",
                              ["sAMAccountName", "whenCreated", "displayName", "givenName", "mail",
                               "userAccountControl", "memberOf", "objectSid"])
            if len(found) != 1:
                return None
            entry = found[0]
            tokens = db.search(entry.dn, ldb.SCOPE_BASE, attrs=["tokenGroups"])
        except ldb.LdbError as e:
            raise Unavailable(f"LDAP: {e}") from e
        sids = {str(ndr_unpack(security.dom_sid, v)) for v in tokens[0].get("tokenGroups", [])}
        get = lambda attr: str(entry[attr][0]) if attr in entry else ""  # noqa: E731
        return {"dn": str(entry.dn), "sam": get("sAMAccountName"), "when_created": get("whenCreated"),
                "display_name": get("displayName") or get("givenName") or get("sAMAccountName"),
                "mail": get("mail"), "uac": int(get("userAccountControl") or 0),
                "sid": str(ndr_unpack(security.dom_sid, entry["objectSid"][0])),
                "sids": sids, "groups": [str(g).split(",", 1)[0][3:].lower() for g in entry.get("memberOf", [])]}

    def min_length(self):
        import ldb
        try:
            found = self.connect().search(self.cfg["base_dn"], ldb.SCOPE_BASE, attrs=["minPwdLength"])
            return int(str(found[0]["minPwdLength"][0]))
        except Exception:
            return 12

    def set_password(self, dn, password):
        import ldb
        db = self.connect()
        msg = ldb.Message()
        msg.dn = ldb.Dn(db, dn)
        msg["unicodePwd"] = ldb.MessageElement(f'"{password}"'.encode("utf-16-le"), ldb.FLAG_MOD_REPLACE,
                                               "unicodePwd")
        try:
            db.modify(msg)
        except ldb.LdbError as e:
            num = e.args[0] if e.args else None
            text = str(e.args[1] if len(e.args) > 1 else e)
            # Richtlinie: Samba meldet über LDAP 53 (UNWILLING_TO_PERFORM) mit
            # 0000052D/check_password_restrictions, Windows 19
            # (CONSTRAINT_VIOLATION); im E2E auf Samba 4.24 gesehen
            if num == ldb.ERR_CONSTRAINT_VIOLATION or (
                    num == ldb.ERR_UNWILLING_TO_PERFORM and ("0000052D" in text or "check_password_restrictions" in text)):
                raise PolicyError(text[:120]) from e
            raise


def excluded(account):
    """Grund, warum das Konto nicht per Link eingerichtet werden darf, sonst None."""
    if account is None:
        return "kein-konto"
    if account["uac"] & UF_ACCOUNTDISABLE:
        return "deaktiviert"
    name = account["sam"].lower()
    if name.startswith("havora-") or name in ("administrator", "krbtgt", "guest") or SERVICE_GROUP in account[
            "groups"]:
        return "dienstkonto"
    domain_sid, _, rid = account["sid"].rpartition("-")
    if int(rid) in PROTECTED_USER_RIDS:
        return "admin"
    for sid in account["sids"]:
        prefix, _, group_rid = sid.rpartition("-")
        if sid in PROTECTED_BUILTIN or (prefix == domain_sid and int(group_rid) in PROTECTED_GROUP_RIDS):
            return "admin"
    return None


class Authelia:
    """TOTP in die Datenbank von Authelia schreiben: authelia storage user totp import (Image von Authelia,
    eingebunden per Mount=type=image), Konfiguration nur mit dem Speicher-Abschnitt (tmpfs)."""

    def __init__(self, cfg):
        self.cfg = cfg["authelia"]
        RUN.mkdir(parents=True, exist_ok=True)
        self.conf = RUN / "authelia.yml"
        fd = os.open(self.conf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write("storage:\n"
                    f"  encryption_key: {json.dumps(self.cfg['encryption_key'])}\n"
                    f"  local:\n    path: {json.dumps(self.cfg['db'])}\n")

    def store(self, user, secret):
        """TOTP des Nutzers ersetzen; gibt created_at aus der Datenbank zurück."""
        now = datetime.datetime.now(datetime.timezone.utc)
        export = RUN / f"totp-{secrets.token_hex(8)}.yml"
        content = ("totp_configurations:\n"
                   f"  - created_at: {now.strftime('%Y-%m-%dT%H:%M:%S.%fZ')}\n"
                   "    last_used_at: null\n"
                   f"    username: {json.dumps(user)}\n"
                   f"    issuer: {json.dumps(self.cfg['issuer'])}\n"
                   f"    algorithm: SHA1\n    digits: {int(self.cfg['digits'])}\n    period: {int(self.cfg['period'])}\n"
                   f"    secret: {base64.b64encode(secret.encode()).decode()}\n")
        fd = os.open(export, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w") as f:
                f.write(content)
            out = subprocess.run([AUTHELIA, "storage", "user", "totp", "import", str(export), "--config",
                                  str(self.conf)], capture_output=True, text=True, timeout=60,
                                 stdin=subprocess.DEVNULL)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise Unavailable(f"Authelia: {e}") from e
        finally:
            export.unlink(missing_ok=True)
        if out.returncode != 0:
            raise Unavailable(f"Authelia: Exit {out.returncode}: {(out.stderr or out.stdout).strip()[-200:]}")
        con = sqlite3.connect(f"file:{self.cfg['db']}?mode=ro", uri=True, timeout=10)
        try:
            row = con.execute("SELECT created_at FROM totp_configurations WHERE username = ?", (user,)).fetchone()
        finally:
            con.close()
        if row is None:
            raise Unavailable("Authelia: TOTP nach dem Import nicht in der Datenbank")
        return str(row[0])



class Helper:
    """Die drei Schritte; jeder prüft Token, Konto und Schritt selbst."""

    def __init__(self, cfg, store=None, directory=None, authelia=None):
        self.cfg = cfg
        self.store = store or invite_store.Store(cfg.get("store", "/var/lib/havora-invite"))
        self.directory = directory or Directory(cfg)
        self.authelia = authelia or Authelia(cfg)
        self.digits = int(cfg["authelia"].get("digits", 6))
        self.period = int(cfg["authelia"].get("period", 30))

    def _check(self, token, record):
        """Konto zur Einladung oder Grund."""
        account = self.directory.account(record["user"])
        reason = excluded(account)
        if reason is None and record.get("when_created") and account["when_created"] != record["when_created"]:
            reason = "anderes-konto"
        return account, reason

    def handle(self, request):
        op, token = request.get("op"), str(request.get("token") or "")
        if op == "ping":
            return {"ok": True}
        digest, record = self.store.check(token)
        if not digest:
            if record in (invite_store.USED, invite_store.EXPIRED, invite_store.REVOKED):
                user = (self.store.load(invite_store.token_hash(token)) or {}).get("user")
            else:
                user = None
            return {"ok": False, "error": "invalid", "reason": record, "user": user}
        try:
            account, reason = self._check(token, record)
        except Unavailable as e:
            return {"ok": False, "error": "unavailable", "reason": str(e)[:120], "user": record["user"]}
        if reason:
            return {"ok": False, "error": "invalid", "reason": reason, "user": record["user"]}
        stage = "totp" if record.get("password_set_at") else "password"
        if op == "open":
            return {"ok": True, "user": account["sam"], "display_name": account["display_name"],
                    "mail": account["mail"], "stage": stage, "min_length": self.directory.min_length()}
        if op == "password":
            return self.password(digest, record, account, str(request.get("password") or ""))
        if op == "totp":
            return self.totp(digest, record, account, str(request.get("secret") or ""), str(request.get("code") or ""))
        return {"ok": False, "error": "failed", "reason": "unbekannt"}

    def password(self, digest, record, account, password):
        if record.get("password_set_at"):
            return {"ok": False, "error": "invalid", "reason": "passwort-schon-gesetzt", "user": account["sam"]}
        if not password or len(password) > 256 or any(ord(c) < 32 for c in password):
            return {"ok": False, "error": "policy", "reason": "format", "user": account["sam"]}

        def apply(current):
            if current.get("password_set_at"):
                raise LookupError("passwort-schon-gesetzt")
            self.directory.set_password(account["dn"], password)

        try:
            done = self.store.mark(digest, "password_set_at", before=apply)
        except PolicyError:
            return {"ok": False, "error": "policy", "reason": "richtlinie", "user": account["sam"]}
        except LookupError as e:
            return {"ok": False, "error": "invalid", "reason": str(e), "user": account["sam"]}
        except Unavailable as e:
            return {"ok": False, "error": "unavailable", "reason": str(e)[:120], "user": account["sam"]}
        except Exception as e:  # ldb.LdbError, z. B. kein Recht (Deny-ACE)
            log("password_failed", user=account["sam"], error=str(e)[:160].replace(" ", "_"))
            return {"ok": False, "error": "failed", "reason": str(e)[:120], "user": account["sam"]}
        if done is None:
            return {"ok": False, "error": "invalid", "reason": "nicht-offen", "user": account["sam"]}
        log("password_set", user=account["sam"])
        return {"ok": True, "stage": "totp"}

    def totp(self, digest, record, account, secret, code):
        if not record.get("password_set_at"):
            return {"ok": False, "error": "invalid", "reason": "passwort-fehlt", "user": account["sam"]}
        try:
            key = base64.b32decode(secret + "=" * (-len(secret) % 8))
        except ValueError:
            key = b""
        if len(key) < 20 or not verify(secret, code, self.period, self.digits):
            return {"ok": False, "error": "code", "reason": "code", "user": account["sam"]}

        def apply(current):
            self.authelia.store(account["sam"], secret)

        try:
            done = self.store.consume(digest, before=apply)
        except Unavailable as e:
            return {"ok": False, "error": "unavailable", "reason": str(e)[:120], "user": account["sam"]}
        if done is None:
            return {"ok": False, "error": "invalid", "reason": "nicht-offen", "user": account["sam"]}
        log("totp_set", user=account["sam"])
        return {"ok": True, "stage": "done"}


class Handler(socketserver.StreamRequestHandler):
    helper = None

    def handle(self):
        try:
            line = self.rfile.readline(8192)
            request = json.loads(line)
            if not isinstance(request, dict):
                raise ValueError("kein Objekt")
            answer = self.helper.handle(request)
        except (ValueError, UnicodeDecodeError):
            answer = {"ok": False, "error": "failed", "reason": "anfrage"}
        except Exception as e:  # nie mit Token oder Passwort
            log("helper_error", error=type(e).__name__)
            answer = {"ok": False, "error": "failed", "reason": type(e).__name__}
        self.wfile.write((json.dumps(answer) + "\n").encode())


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def call(request, path=SOCKET, timeout=90):
    """Anfrage an den Helfer (für die öffentliche Seite)."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(str(path))
        s.sendall((json.dumps(request) + "\n").encode())
        data = b""
        while not data.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    return json.loads(data)


def housekeeping(helper):
    while True:
        threading.Event().wait(3600)
        try:
            helper.store.cleanup()
        except Exception as e:  # nur aufräumen
            log("cleanup_failed", error=type(e).__name__)


def stop(signum, frame):
    """SIGTERM: serve_forever verlassen und mit 0 enden."""
    raise SystemExit(0)


def main():
    cfg = json.loads(CONFIG.read_text())
    helper = Helper(cfg)
    Handler.helper = helper
    SOCKET.parent.mkdir(parents=True, exist_ok=True)
    SOCKET.unlink(missing_ok=True)
    old = os.umask(0o077)
    server = Server(str(SOCKET), Handler)
    os.umask(old)
    threading.Thread(target=housekeeping, args=(helper,), daemon=True).start()
    log("helper_started", socket=str(SOCKET))
    # Läuft als PID 1 im Container: Ohne eigenen Handler ignoriert der Kernel
    # SIGTERM, podman stop wartet 10 s und tötet mit SIGKILL (Exit 137)
    signal.signal(signal.SIGTERM, stop)
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
