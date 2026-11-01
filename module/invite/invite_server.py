#!/usr/bin/python3
"""Willkommensseite für Einladungslinks (Dienst havora-identity-invite).

Läuft im Pod havora-identity (Netz mit dem DC geteilt) im Image von Samba
(Python 3 mit den Samba-Bibliotheken für LDAP); das Programm kommt aus dem
Paket. havora-proxy leitet start.<domain> hierher (127.0.0.1:9092).

Ablauf (Entscheidung Thorsten 2026-11-01):
  1. GET /i/<token>: Link prüfen (nur SHA-256 abgelegt, einmal nutzbar,
     Ablauf, Konto aktiv, kein Admin- oder Dienstkonto). Gültig: Sitzung
     (Cookie), Weiterleitung auf /, das Token verschwindet aus der Adresse.
  2. Eigenes Passwort: im AD gesetzt als havora-authelia (Recht "Kennwort
     zurücksetzen", Deny-ACEs für Admins, scripts/reset-acl); das AD prüft
     die Richtlinie und setzt pwdLastSet auf jetzt (ein ausstehender
     Wechsel entfällt). Danach ist der Link verbraucht.
  3. TOTP: Schlüssel nur in der Sitzung, QR auf dem Bildschirm, Testcode;
     erst dann in Authelia (authelia storage user totp import, ersetzt
     einen vorab erzeugten).
  4. Fertig: Links zu den Anwendungen.

Sicherheit: CSRF-Token je Sitzung und Prüfung von Origin, strenge CSP (kein
Skript), Fehler immer gleich und mit fester Mindestdauer, Begrenzung je
Adresse, Protokoll ohne Token und Passwörter (CrowdSec-Parser
havora/identity-invite).
"""
import base64
import collections
import datetime
import hashlib
import hmac
import html
import http.server
import json
import os
import secrets
import socketserver
import sqlite3
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import invite_store  # noqa: E402
import invite_texts  # noqa: E402

CONFIG = Path(os.environ.get("HAVORA_INVITE_CONFIG", "/etc/havora-invite/config.json"))
RUN = Path(os.environ.get("HAVORA_INVITE_RUN", "/run/havora-invite"))
AUTHELIA = os.environ.get("HAVORA_INVITE_AUTHELIA", "/opt/authelia/app/authelia")
COOKIE = "__Host-havora_invite"
SESSION_IDLE = 30 * 60
SESSION_MAX = 60 * 60
# Feste Mindestdauer für die Prüfung eines Links (gültig wie ungültig)
FLOOR = 0.5
# Fehlversuche je Adresse (Links, Formulare ohne Sitzung) in 15 Minuten;
# danach 429. CrowdSec sperrt schon früher (Szenario havora/identity-invite-bf)
FAIL_WINDOW = 15 * 60
FAIL_PER_IP = 10
FAIL_GLOBAL = 200
# Versuche je Sitzung für Passwort und Code
TRIES = 10
CSP = ("default-src 'none'; style-src 'self'; img-src 'self' data:; font-src 'self'; form-action 'self'; "
       "frame-ancestors 'none'; base-uri 'none'")
# Geschützte Gruppen und Konten (wie scripts/reset-acl)
PROTECTED_BUILTIN = {"S-1-5-32-544", "S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-550", "S-1-5-32-551",
                     "S-1-5-32-552"}
PROTECTED_GROUP_RIDS = {512, 516, 518, 519, 521, 526, 527}
PROTECTED_USER_RIDS = {500, 501, 502}
SERVICE_GROUP = "havora-service-accounts"
UF_ACCOUNTDISABLE = 0x2


def log(event, **fields):
    """Eine Zeile ins Journal (LogDriver=journald, Kennung havora-invite); nie Token oder Passwort.

    Feste Reihenfolge ip, reason, user, Rest (Parser havora/identity-invite-logs)."""
    order = [k for k in ("ip", "reason", "user") if k in fields] + [k for k in fields if k not in ("ip", "reason",
                                                                                                   "user")]
    parts = [f"event={event}"] + [f"{k}={fields[k]}" for k in order if fields[k] not in (None, "")]
    print(" ".join(parts), flush=True)


class Unavailable(Exception):
    """DC bzw. Authelia nicht erreichbar."""


class PolicyError(Exception):
    """Passwort verletzt die Richtlinie des AD."""


# --- TOTP ------------------------------------------------------------------

def new_secret():
    return base64.b32encode(secrets.token_bytes(32)).decode().rstrip("=")


def hotp(secret, counter, digits=6):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 10 ** digits:0{digits}d}"


def verify(secret, code, period=30, digits=6, now=None, window=1):
    code = "".join(ch for ch in str(code) if ch.isdigit())
    if len(code) != digits:
        return False
    counter = int((now or time.time()) // period)
    ok = False
    for delta in range(-window, window + 1):
        ok |= hmac.compare_digest(hotp(secret, counter + delta, digits), code)
    return ok


def otpauth(secret, issuer, account, digits=6, period=30):
    label = urllib.parse.quote(f"{issuer}:{account}", safe=":@")
    query = urllib.parse.urlencode({"secret": secret, "issuer": issuer, "algorithm": "SHA1", "digits": digits,
                                    "period": period}, quote_via=urllib.parse.quote)
    return f"otpauth://totp/{label}?{query}"


def qr_svg(text):
    """QR-Code als SVG (python3-qrcode des Hosts, nur die Matrix), Rand 4 Module."""
    import qrcode
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, border=4)
    qr.add_data(text)
    qr.make(fit=True)
    matrix = qr.get_matrix()
    n = len(matrix)
    path = "".join(f"M{x} {y}h1v1h-1z" for y, row in enumerate(matrix) for x, cell in enumerate(row) if cell)
    return (f'<svg class="qr" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {n} {n}" width="232" height="232" '
            f'shape-rendering="crispEdges" role="img" aria-label="QR-Code"><rect width="{n}" height="{n}" '
            f'fill="#ffffff"/><path fill="#0b1a2e" d="{path}"/></svg>')


def app_issuer(name, locale=None):
    """Aussteller ohne Zeichen, an denen Apps scheitern (wie lib/havora_totp.py)."""
    import re
    word = "und" if (locale or "de_DE")[:2] == "de" else "and"
    name = re.sub(r"\s*&\s*", f" {word} ", name or "")
    name = re.sub(r"[+=#?%:]", " ", name)
    return re.sub(r"\s+", " ", name).strip() or "Havora Workspace"


# --- AD und Authelia ---------------------------------------------------------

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
            if num == ldb.ERR_CONSTRAINT_VIOLATION:
                raise PolicyError(str(e.args[1] if len(e.args) > 1 else e)[:120]) from e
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


# --- Begrenzung und Sitzungen -----------------------------------------------

class Limiter:
    """Fehlversuche je Adresse und gesamt in einem gleitenden Fenster."""

    def __init__(self, per_ip=FAIL_PER_IP, total=FAIL_GLOBAL, window=FAIL_WINDOW):
        self.per_ip, self.total, self.window = per_ip, total, window
        self.hits = collections.defaultdict(collections.deque)
        self.all = collections.deque()
        self.lock = threading.Lock()

    def _prune(self, queue, now):
        while queue and queue[0] <= now - self.window:
            queue.popleft()

    def blocked(self, ip, now=None):
        now = now or time.monotonic()
        with self.lock:
            queue = self.hits.get(ip)
            if queue is not None:
                self._prune(queue, now)
            self._prune(self.all, now)
            return (queue is not None and len(queue) >= self.per_ip) or len(self.all) >= self.total

    def fail(self, ip, now=None):
        now = now or time.monotonic()
        with self.lock:
            self.hits[ip].append(now)
            self.all.append(now)
            if len(self.hits) > 10000:
                for key in [k for k, q in self.hits.items() if not q or q[-1] <= now - self.window]:
                    del self.hits[key]


class Sessions:
    def __init__(self):
        self.data = {}
        self.lock = threading.Lock()

    def new(self, **values):
        sid = secrets.token_urlsafe(32)
        now = time.monotonic()
        with self.lock:
            self.data[sid] = dict(values, csrf=secrets.token_urlsafe(32), created=now, seen=now, tries=0)
        return sid

    def get(self, sid):
        if not sid:
            return None
        now = time.monotonic()
        with self.lock:
            session = self.data.get(sid)
            if session is None:
                return None
            if now - session["seen"] > SESSION_IDLE or now - session["created"] > SESSION_MAX:
                del self.data[sid]
                return None
            session["seen"] = now
            return session

    def drop(self, sid):
        with self.lock:
            self.data.pop(sid, None)

    def expire(self):
        now = time.monotonic()
        with self.lock:
            for sid in [s for s, v in self.data.items()
                        if now - v["seen"] > SESSION_IDLE or now - v["created"] > SESSION_MAX]:
                del self.data[sid]


# --- Seiten ------------------------------------------------------------------

def esc(value):
    return html.escape(str(value), quote=True)


class App:
    def __init__(self, cfg, store=None, directory=None, authelia=None):
        self.cfg = cfg
        self.t = invite_texts.texts(cfg.get("locale"))
        self.store = store or invite_store.Store(cfg.get("store", "/var/lib/havora-invite"))
        self.directory = directory or Directory(cfg)
        self.authelia = authelia or Authelia(cfg)
        self.sessions = Sessions()
        self.limiter = Limiter()
        self.origin = cfg["start_url"].rstrip("/")
        self.customer = cfg.get("customer") or "Havora Workspace"
        self.issuer = app_issuer(self.customer, cfg.get("locale"))
        self.digits = int(cfg["authelia"].get("digits", 6))
        self.period = int(cfg["authelia"].get("period", 30))
        # Logo nur mit havora-branding (ExecStartPre legt die Markierung an)
        self.branding = (self.store.root / "branding").exists()

    # Rahmen
    def page(self, title, body, step=None):
        t = self.t
        steps = ""
        if step:
            items = "".join(f'<li class="{"done" if i < step else "now" if i == step else ""}">{esc(name)}</li>'
                            for i, name in enumerate(t["steps"], 1))
            steps = f'<ol class="steps" aria-label="{esc(t["step_of"].format(n=min(step, 3)))}">{items}</ol>'
        if self.branding:
            logo = ('<picture><source srcset="/_havora/branding/logo-dunkel.svg" '
                    'media="(prefers-color-scheme: dark)"><img class="logo" src="/_havora/branding/logo-hell.svg" '
                    'alt="Havora Workspace" width="200" height="40"></picture>')
        else:
            logo = '<p class="wordmark">Havora <span>Workspace</span></p>'
        return (f'<!DOCTYPE html>\n<html lang="{t["lang"]}"><head><meta charset="utf-8">'
                '<meta name="viewport" content="width=device-width, initial-scale=1">'
                '<meta name="robots" content="noindex, nofollow">'
                f'<title>{esc(title)} · {esc(self.customer)}</title>'
                '<link rel="icon" href="/_havora/branding/favicon.svg" type="image/svg+xml">'
                '<link rel="stylesheet" href="/static/invite.css"></head><body><main class="card">'
                f'<header>{logo}<p class="customer">{esc(self.customer)}</p></header>{steps}'
                f'{body}</main><footer>{esc(t["footer"].format(customer=self.customer))}</footer></body></html>')

    def message(self, title_key, text_key, extra=""):
        t = self.t
        body = f'<h1>{esc(t[title_key].format(customer=self.customer))}</h1>' \
               f'<p>{esc(t[text_key].format(customer=self.customer))}</p>{extra}'
        return self.page(t[title_key].format(customer=self.customer), body)

    def invalid(self):
        return self.message("invalid_title", "invalid_text", f'<p class="hint">{esc(self.t["invalid_hint"])}</p>')

    def error_box(self, text):
        return f'<p class="error" role="alert">{esc(text)}</p>' if text else ""

    def password_page(self, session, error=""):
        t = self.t
        min_length = session.get("min_length", 12)
        rules = "".join(f"<li>{esc(r.format(min_length=min_length))}</li>" for r in t["rules"])
        mail = f'<p class="small">{esc(t["account_or_mail"].format(mail=session["mail"]))}</p>' \
            if session.get("mail") else ""
        body = (f'<h1>{esc(t["hello"].format(name=session["display_name"]))}</h1>'
                f'<p>{esc(t["intro"].format(customer=self.customer))}</p>'
                f'<dl class="account"><dt>{esc(t["account"])}</dt><dd><code>{esc(session["user"])}</code></dd></dl>'
                f'{mail}<h2>{esc(t["password_head"])}</h2>{self.error_box(error)}'
                f'<form method="post" action="/password" autocomplete="on">'
                f'<input type="hidden" name="csrf" value="{esc(session["csrf"])}">'
                f'<input type="text" name="username" value="{esc(session["user"])}" autocomplete="username" '
                f'hidden readonly>'
                f'<label for="pw1">{esc(t["password"])}</label>'
                f'<input id="pw1" type="password" name="password" autocomplete="new-password" required '
                f'minlength="{min_length}" maxlength="256" autofocus>'
                f'<label for="pw2">{esc(t["password_repeat"])}</label>'
                f'<input id="pw2" type="password" name="password2" autocomplete="new-password" required '
                f'minlength="{min_length}" maxlength="256">'
                f'<div class="rules"><p>{esc(t["rules_head"])}</p><ul>{rules}</ul></div>'
                f'<p class="small">{esc(t["password_tip"])}</p>'
                f'<button type="submit">{esc(t["password_submit"])}</button></form>')
        return self.page(t["password_head"], body, step=2)

    def totp_page(self, session, error=""):
        t = self.t
        secret = session["totp_secret"]
        uri = otpauth(secret, self.issuer, session["user"], self.digits, self.period)
        grouped = " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))
        done = f'<p class="ok">{esc(t["password_done"])}</p>' if session.get("password_set") else ""
        body = (f'{done}<h1>{esc(t["totp_head"])}</h1><p>{esc(t["totp_intro"].format(customer=self.customer))}</p>'
                f'<h2>{esc(t["apps_head"])}</h2><p>{esc(t["apps"])}</p>'
                f'<p class="warn">{esc(t["not_vault"])}</p>'
                f'<h2>{esc(t["scan_head"])}</h2><p>{esc(t["scan"])}</p>'
                f'<div class="qrbox">{qr_svg(uri)}</div>'
                f'<p class="small">{esc(t["app_entry"].format(issuer=self.issuer, account=session["user"]))}</p>'
                f'<details><summary>{esc(t["manual"])}</summary><p><code class="secret">{esc(grouped)}</code></p>'
                f'<p class="small">{esc(t["kind"].format(digits=self.digits, period=self.period))}</p></details>'
                f'<h2>{esc(t["code_head"])}</h2>{self.error_box(error)}'
                f'<form method="post" action="/totp" autocomplete="off">'
                f'<input type="hidden" name="csrf" value="{esc(session["csrf"])}">'
                f'<label for="code">{esc(t["code"])}</label>'
                f'<input id="code" name="code" inputmode="numeric" pattern="[0-9 ]*" maxlength="8" '
                f'autocomplete="one-time-code" required>'
                f'<button type="submit">{esc(t["code_submit"])}</button></form>')
        return self.page(t["totp_head"], body, step=3)

    def done_page(self):
        t = self.t
        links = "".join(f'<li><a href="{esc(link["url"])}">{esc(t["link_" + link["key"]])}</a>'
                        f'<span class="small">{esc(urllib.parse.urlsplit(link["url"]).netloc)}</span></li>'
                        for link in self.cfg.get("links", []) if "link_" + link["key"] in t)
        body = (f'<h1>{esc(t["done_title"])}</h1><p>{esc(t["done_text"])}</p>'
                f'<h2>{esc(t["links_head"])}</h2><ul class="links">{links}</ul>'
                f'<h2>{esc(t["devices_head"])}</h2><p>{esc(t["devices"])}</p>'
                f'<p class="small">{esc(t["link_used"])}</p>')
        return self.page(t["done_title"], body, step=4)

    # Abläufe
    def open_link(self, token, ip):
        """GET /i/<token>: (Status, Seite, Sitzungs-ID oder None)."""
        start = time.monotonic()
        try:
            if self.limiter.blocked(ip):
                log("rate_limited", ip=ip)
                return 429, self.message("busy_title", "busy_text"), None
            digest, record = self.store.check(token)
            reason = None if digest else record
            if not digest and reason in (invite_store.USED, invite_store.EXPIRED, invite_store.REVOKED):
                record = self.store.load(invite_store.token_hash(token))   # nur fürs Protokoll
            account = None
            if digest:
                try:
                    account = self.directory.account(record["user"])
                except Unavailable as e:
                    log("unavailable", ip=ip, user=record["user"], error=str(e)[:120].replace(" ", "_"))
                    return 503, self.message("unavailable_title", "unavailable_text"), None
                reason = excluded(account)
                if reason is None and record.get("when_created") and account["when_created"] != record["when_created"]:
                    reason = "anderes-konto"
            if reason:
                self.limiter.fail(ip)
                log("link_invalid", ip=ip, reason=reason, user=record.get("user") if isinstance(record, dict) else None)
                return 404, self.invalid(), None
            sid = self.sessions.new(digest=digest, user=account["sam"], dn=account["dn"],
                                    when_created=account["when_created"], display_name=account["display_name"],
                                    mail=account["mail"], stage="password", min_length=self.directory.min_length())
            log("link_opened", ip=ip, user=account["sam"])
            return 303, "", sid
        finally:
            rest = FLOOR - (time.monotonic() - start)
            if rest > 0:
                time.sleep(rest)

    def submit_password(self, session, form, ip):
        t = self.t
        password, repeat = form.get("password", ""), form.get("password2", "")
        session["tries"] += 1
        if session["tries"] > TRIES:
            return 429, self.message("busy_title", "busy_text")
        min_length = session.get("min_length", 12)
        if not password:
            return 400, self.password_page(session, t["err_empty"])
        if password != repeat:
            return 400, self.password_page(session, t["err_mismatch"])
        if len(password) < min_length:
            return 400, self.password_page(session, t["err_too_short"].format(min_length=min_length))
        if len(password) > 256 or any(ord(c) < 32 for c in password):
            return 400, self.password_page(session, t["err_policy"])

        def apply(record):
            # Unter der Sperre: Konto erneut prüfen (Admin geworden?), dann setzen
            account = self.directory.account(record["user"])
            reason = excluded(account)
            if reason or account["when_created"] != session["when_created"]:
                raise LookupError(reason or "anderes-konto")
            self.directory.set_password(account["dn"], password)

        try:
            record = self.store.consume(session["digest"], before=apply)
        except PolicyError as e:
            log("password_rejected", ip=ip, user=session["user"], reason="richtlinie")
            del e
            return 400, self.password_page(session, t["err_policy"])
        except LookupError as e:
            log("link_invalid", ip=ip, user=session["user"], reason=str(e))
            return 404, self.invalid()
        except Unavailable as e:
            log("unavailable", ip=ip, user=session["user"], error=str(e)[:120].replace(" ", "_"))
            return 503, self.message("unavailable_title", "unavailable_text")
        except Exception as e:  # z. B. ldb.LdbError: kein Recht (Deny-ACE)
            log("password_failed", ip=ip, user=session["user"], error=str(e)[:120].replace(" ", "_"))
            return 400, self.password_page(session, t["err_failed"])
        if record is None:
            log("link_invalid", ip=ip, user=session["user"], reason="schon-genutzt")
            return 404, self.invalid()
        log("password_set", ip=ip, user=session["user"])
        session.update(stage="totp", password_set=True, tries=0, totp_secret=new_secret())
        return 303, ""

    def submit_totp(self, session, form, ip):
        t = self.t
        session["tries"] += 1
        if session["tries"] > TRIES:
            return 429, self.message("busy_title", "busy_text")
        if not verify(session["totp_secret"], form.get("code", ""), self.period, self.digits):
            log("totp_wrong", ip=ip, user=session["user"])
            return 400, self.totp_page(session, t["err_code"].format(period=self.period))
        try:
            self.authelia.store(session["user"], session["totp_secret"])
        except Unavailable as e:
            log("totp_failed", ip=ip, user=session["user"], error=str(e)[:120].replace(" ", "_"))
            return 503, self.totp_page(session, t["err_totp_failed"])
        log("totp_set", ip=ip, user=session["user"])
        session.update(stage="done", totp_secret=None)
        return 303, ""


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "havora-invite"
    sys_version = ""
    app = None
    static = HERE / "static"

    def log_message(self, fmt, *args):  # kein Zugriffsprotokoll (Token im Pfad); das schreibt Caddy ohne /i/
        pass

    def client_ip(self):
        # Caddy setzt X-Forwarded-For selbst (Client kann ihn nicht vorgeben); der Dienst ist nur auf
        # 127.0.0.1 veröffentlicht
        forwarded = self.headers.get("X-Forwarded-For", "")
        ip = forwarded.split(",")[-1].strip() if forwarded else self.client_address[0]
        return "".join(ch for ch in ip if ch in "0123456789abcdefABCDEF.:")[:45] or "-"

    def cookie(self):
        for part in self.headers.get("Cookie", "").split(";"):
            key, _, value = part.strip().partition("=")
            if key == COOKIE:
                return value
        return None

    def send(self, status, body="", sid=None, location=None, clear=False, content_type="text/html; charset=utf-8",
             cache="no-store"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", cache)
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if location:
            self.send_header("Location", location)
        if sid:
            self.send_header("Set-Cookie", f"{COOKIE}={sid}; Path=/; Secure; HttpOnly; SameSite=Strict; "
                                           f"Max-Age={SESSION_MAX}")
        if clear:
            self.send_header("Set-Cookie", f"{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        app = self.app
        path = urllib.parse.urlsplit(self.path).path
        if path == "/health":
            return self.send(200, "ok", content_type="text/plain")
        if path == "/static/invite.css":
            return self.send(200, (self.static / "invite.css").read_bytes(), content_type="text/css",
                             cache="public, max-age=3600")
        if path.startswith("/i/"):
            status, body, sid = app.open_link(path[3:], self.client_ip())
            if sid:
                return self.send(303, sid=sid, location="/")
            return self.send(status, body, clear=True)
        if path != "/":
            return self.send(404, app.invalid())
        sid = self.cookie()
        session = app.sessions.get(sid)
        if session is None:
            return self.send(200, app.message("landing_title", "landing_text"), clear=bool(sid))
        if session["stage"] == "password":
            return self.send(200, app.password_page(session))
        if session["stage"] == "totp":
            return self.send(200, app.totp_page(session))
        app.sessions.drop(sid)
        return self.send(200, app.done_page(), clear=True)

    def do_POST(self):
        app = self.app
        ip = self.client_ip()
        path = urllib.parse.urlsplit(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        if length > 4096:
            return self.send(413, app.invalid())
        form = {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(length).decode(errors="replace"),
                                                          max_num_fields=10).items()}
        sid = self.cookie()
        session = app.sessions.get(sid)
        origin = self.headers.get("Origin")
        stage = {"/password": "password", "/totp": "totp"}.get(path)
        if (session is None or stage is None or session["stage"] != stage
                or not hmac.compare_digest(form.get("csrf", ""), session["csrf"])
                or (origin is not None and origin != app.origin)):
            app.limiter.fail(ip)
            log("form_rejected", ip=ip, reason="sitzung" if session is None else "csrf")
            if session is None and sid:
                return self.send(400, app.message("expired_session_title", "expired_session_text"), clear=True)
            return self.send(400, app.invalid(), clear=session is None)
        if stage == "password":
            status, body = app.submit_password(session, form, ip)
        else:
            status, body = app.submit_totp(session, form, ip)
        if status == 303:
            return self.send(303, location="/")
        return self.send(status, body)


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def housekeeping(app):
    while True:
        time.sleep(300)
        app.sessions.expire()
        try:
            app.store.cleanup()
        except Exception as e:  # nur aufräumen
            log("cleanup_failed", error=str(e)[:120].replace(" ", "_"))


def main():
    cfg = json.loads(CONFIG.read_text())
    app = App(cfg)
    Handler.app = app
    host, _, port = cfg.get("listen", "0.0.0.0:9092").rpartition(":")
    server = Server((host, int(port)), Handler)
    threading.Thread(target=housekeeping, args=(app,), daemon=True).start()
    log("started", listen=cfg.get("listen", "0.0.0.0:9092"), url=app.origin)
    server.serve_forever()


if __name__ == "__main__":
    main()
