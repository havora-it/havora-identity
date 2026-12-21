#!/usr/bin/python3
"""Willkommensseite für Einladungslinks (öffentlicher Teil, Container havora-identity-invite).

havora-proxy leitet start.<domain> hierher (Unix-Socket
/run/havora-proxy/identity/invite.sock, ab 0.40.0). Dieser Teil
hat keine Geheimnisse, keine Ablage der Einladungen und kein Verzeichnis
von Authelia (Rechtetrennung, Entscheidung Thorsten 2026-11-02): Er zeigt
die Seiten, prüft Formulare (CSRF, Origin, Länge, Begrenzung je Adresse)
und fragt für alles andere den Helfer über einen Unix-Socket
(invite_helper.py), der Token, Konto und Schritt selbst prüft.

Ablauf:
  1. GET /i/<token>: Helfer prüft den Link. Gültig: Sitzung (Cookie), 303
     auf /, das Token verschwindet aus der Adresse (bleibt nur in der
     Sitzung im Speicher).
  2. Eigenes Passwort (Helfer setzt es im AD). Ist es schon gesetzt (Link
     erneut geöffnet), geht es direkt zu 3.
  3. TOTP: Schlüssel nur in der Sitzung, QR, Testcode; der Helfer prüft den
     Code erneut und importiert ihn in Authelia. Erst dann ist der Link
     verbraucht.
  4. Fertig: Links zu den Anwendungen.

Sicherheit: CSRF-Token je Sitzung und Prüfung von Origin, strenge CSP (kein
Skript), Fehler immer gleich und mit fester Mindestdauer, Begrenzung je
Adresse (zweite Ebene hinter dem Rate-Limit von havora-proxy), Protokoll
ohne Token und Passwörter (CrowdSec-Parser havora/identity-invite-logs).
"""
import base64
import collections
import hashlib
import hmac
import html
import http.server
import json
import os
import secrets
import signal
import socketserver
import struct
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
# Unix-Socket im Verzeichnis, das havora-proxy (Caddy) sieht (ab 0.40.0); Pfad im Container
DEFAULT_LISTEN = "unix:/run/havora-invite-listen/invite.sock"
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
    def __init__(self, cfg, helper=None):
        self.cfg = cfg
        self.t = invite_texts.texts(cfg.get("locale"))
        # Helfer über den Unix-Socket (invite_helper.call); Tests geben eine Funktion
        if helper is None:
            import invite_helper
            helper = invite_helper.call
        self.helper = helper
        self.sessions = Sessions()
        self.limiter = Limiter()
        self.origin = cfg["start_url"].rstrip("/")
        self.customer = cfg.get("customer") or "Havora Workspace"
        self.issuer = app_issuer(self.customer, cfg.get("locale"))
        self.digits = int(cfg["authelia"].get("digits", 6))
        self.period = int(cfg["authelia"].get("period", 30))
        # Logo nur mit havora-branding (ExecStartPre legt die Markierung an)
        self.branding = Path(cfg.get("branding_marker", "/run/havora-invite-socket/branding")).exists()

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
                '<meta name="referrer" content="same-origin">'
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
        done = f'<p class="ok">{esc(t["password_done"])}</p>' if session.get("password_set") else \
            f'<p class="ok">{esc(t["password_already"])}</p>' if session.get("resumed") else ""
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

    def external(self, url, text):
        """Link auf einen anderen Host (Anwendungen, Zertifikatsseite): neuer Tab mit Hinweis für
        Screenreader (Grundregel Thorsten 2026-12-19/21). Formulare der Einladung bleiben im Tab."""
        return (f'<a href="{esc(url)}" target="_blank" rel="noopener noreferrer">{esc(text)}'
                f'<span class="visually-hidden"> ({esc(self.t["new_tab"])})</span></a>')

    def done_page(self):
        t = self.t
        links = "".join(f'<li>{self.external(link["url"], t["link_" + link["key"]])}'
                        f'<span class="small">{esc(urllib.parse.urlsplit(link["url"]).netloc)}</span></li>'
                        for link in self.cfg.get("links", []) if "link_" + link["key"] in t)
        body = (f'<h1>{esc(t["done_title"])}</h1><p>{esc(t["done_text"])}</p>'
                f'<h2>{esc(t["links_head"])}</h2><ul class="links">{links}</ul>'
                f'<h2>{esc(t["devices_head"])}</h2><p>{esc(t["devices"])}</p>'
                + (f'<p>{esc(t["devices_cert"])} {self.external(self.cfg["cert_url"], t["devices_cert_link"])}</p>'
                   if self.cfg.get("cert_url") else "")
                + f'<p class="small">{esc(t["link_used"])}</p>')
        return self.page(t["done_title"], body, step=4)

    # Abläufe
    def ask(self, request, ip):
        """Anfrage an den Helfer; Fehler des Helfers bzw. Socket als unavailable."""
        try:
            return self.helper(request)
        except (OSError, ValueError) as e:
            log("unavailable", ip=ip, error=type(e).__name__)
            return {"ok": False, "error": "unavailable", "reason": type(e).__name__}

    def open_link(self, token, ip):
        """GET /i/<token>: (Status, Seite, Sitzungs-ID oder None)."""
        start = time.monotonic()
        try:
            if self.limiter.blocked(ip):
                log("rate_limited", ip=ip)
                return 429, self.message("busy_title", "busy_text"), None
            if not invite_store.valid_format(token):
                answer = {"ok": False, "error": "invalid", "reason": "format"}
            else:
                answer = self.ask({"op": "open", "token": token}, ip)
            if answer.get("error") == "unavailable":
                return 503, self.message("unavailable_title", "unavailable_text"), None
            if not answer.get("ok"):
                self.limiter.fail(ip)
                log("link_invalid", ip=ip, reason=answer.get("reason"), user=answer.get("user"))
                return 404, self.invalid(), None
            stage = answer["stage"]
            sid = self.sessions.new(token=token, user=answer["user"], display_name=answer["display_name"],
                                    mail=answer.get("mail"), stage=stage, min_length=answer.get("min_length", 12),
                                    totp_secret=new_secret() if stage == "totp" else None,
                                    resumed=stage == "totp")
            log("link_opened", ip=ip, user=answer["user"], stage=stage)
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
        answer = self.ask({"op": "password", "token": session["token"], "password": password}, ip)
        error = answer.get("error")
        if answer.get("ok"):
            log("password_set", ip=ip, user=session["user"])
            session.update(stage="totp", password_set=True, tries=0, totp_secret=new_secret())
            return 303, ""
        if error == "policy":
            log("password_rejected", ip=ip, reason=answer.get("reason"), user=session["user"])
            return 400, self.password_page(session, t["err_policy"])
        if error == "unavailable":
            return 503, self.message("unavailable_title", "unavailable_text")
        if error == "invalid":
            log("link_invalid", ip=ip, reason=answer.get("reason"), user=session["user"])
            return 404, self.invalid()
        log("password_failed", ip=ip, reason=answer.get("reason", "")[:60].replace(" ", "_"), user=session["user"])
        return 400, self.password_page(session, t["err_failed"])

    def submit_totp(self, session, form, ip):
        t = self.t
        session["tries"] += 1
        if session["tries"] > TRIES:
            return 429, self.message("busy_title", "busy_text")
        code = form.get("code", "")
        if not verify(session["totp_secret"], code, self.period, self.digits):
            log("totp_wrong", ip=ip, user=session["user"])
            return 400, self.totp_page(session, t["err_code"].format(period=self.period))
        answer = self.ask({"op": "totp", "token": session["token"], "secret": session["totp_secret"], "code": code},
                          ip)
        if answer.get("ok"):
            log("totp_set", ip=ip, user=session["user"])
            session.update(stage="done", totp_secret=None, token=None)
            return 303, ""
        if answer.get("error") == "code":
            log("totp_wrong", ip=ip, user=session["user"])
            return 400, self.totp_page(session, t["err_code"].format(period=self.period))
        if answer.get("error") == "invalid":
            log("link_invalid", ip=ip, reason=answer.get("reason"), user=session["user"])
            return 404, self.invalid()
        log("totp_failed", ip=ip, reason=answer.get("reason", "")[:60].replace(" ", "_"), user=session["user"])
        return 503, self.totp_page(session, t["err_totp_failed"])


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "havora-invite"
    sys_version = ""
    app = None
    static = HERE / "static"

    def log_message(self, fmt, *args):  # kein Zugriffsprotokoll (Token im Pfad); das schreibt Caddy ohne /i/
        pass

    def client_ip(self):
        # Caddy setzt X-Forwarded-For selbst (Client kann ihn nicht vorgeben). Über den Unix-Socket
        # (Verzeichnis nur für hv-proxy, Entscheidung Thorsten 2026-11-07) kann kein anderer lokaler
        # Prozess einen eigenen Kopf mitschicken
        forwarded = self.headers.get("X-Forwarded-For", "")
        peer = self.client_address[0] if isinstance(self.client_address, tuple) and self.client_address else ""
        ip = forwarded.split(",")[-1].strip() if forwarded else peer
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
        # same-origin statt no-referrer: Bei no-referrer schickt Chrome beim
        # Absenden des Formulars Origin: null, die Origin-Prüfung wies dann
        # jeden POST ab (form_rejected reason=csrf, 2026-12-04). Fremde Seiten
        # bekommen weiter keinen Referer; die Antwort auf den Link (/i/…)
        # bleibt bei no-referrer, damit das Token nie als Referer weitergeht
        policy = "no-referrer" if self.path.startswith("/i/") else "same-origin"
        self.send_header("Referrer-Policy", policy)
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


class UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """HTTP über einen Unix-Socket (listen: unix:<pfad>). Zugriff regelt das Verzeichnis
    (/run/havora-proxy/identity, 0750 hv-identity:hv-proxy), der Socket selbst ist 0666."""
    daemon_threads = True

    def server_bind(self):
        path = Path(self.server_address)
        if path.is_socket():
            path.unlink()  # alter Socket nach Absturz bzw. podman kill
        super().server_bind()
        path.chmod(0o666)


def make_server(listen, handler):
    """listen: 'unix:<pfad>' oder '<host>:<port>' (bis 0.39: 0.0.0.0:9092)."""
    if listen.startswith("unix:"):
        return UnixServer(listen[len("unix:"):], handler)
    host, _, port = listen.rpartition(":")
    return Server((host, int(port)), handler)


def housekeeping(app):
    while True:
        time.sleep(300)
        app.sessions.expire()


def stop(signum, frame):
    """SIGTERM: serve_forever verlassen und mit 0 enden."""
    raise SystemExit(0)


def main():
    cfg = json.loads(CONFIG.read_text())
    app = App(cfg)
    Handler.app = app
    listen = cfg.get("listen", DEFAULT_LISTEN)
    server = make_server(listen, Handler)
    threading.Thread(target=housekeeping, args=(app,), daemon=True).start()
    log("started", listen=listen, url=app.origin)
    # Läuft als PID 1 im Container: Ohne eigenen Handler ignoriert der Kernel
    # SIGTERM, podman stop wartet 10 s und tötet mit SIGKILL (Exit 137)
    signal.signal(signal.SIGTERM, stop)
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
