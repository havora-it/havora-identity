#!/usr/bin/python3
"""E2E-Prüfungen für havora-identity auf dem Testserver (als root).

Spricht Authelia und SAMADCON direkt über ihre Ports auf 127.0.0.1 an, so
wie havora-proxy (mit X-Forwarded-*). Zustand (TOTP-Secret) liegt in
/root/identity-e2e.json, damit die Prüfung nach einem Neustart weiterläuft.

Aufruf: identity-e2e.py <schritt> [optionen], Schritte siehe main().
Ausgaben ohne Passwörter und Secrets.
"""
import base64
import email
import hashlib
import hmac
import http.client
import json
import socket
import re
import secrets
import ssl
import struct
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

STATE = Path("/root/identity-e2e.json")
SINK = Path("/root/smtp-sink")
# Authelia nur über den Unix-Socket (ab 0.40.0), wie Caddy; root darf verbinden
AUTHELIA = "/run/havora-proxy/authelia/authelia.sock"


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("localhost", timeout=timeout)
        self.unix_path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.unix_path)
SAMADCON = ("127.0.0.1", 9443)
CLIENT_ID = "havora-e2e"


def config():
    import yaml
    return yaml.safe_load(Path("/var/lib/havora/havora.yaml").read_text())


def domain():
    return config()["domain"]["primary"]


def state():
    return json.loads(STATE.read_text()) if STATE.exists() else {}


def save(**values):
    data = state()
    data.update(values)
    STATE.write_text(json.dumps(data))
    STATE.chmod(0o600)


def fail(text):
    print(f"FEHLER {text}")
    sys.exit(1)


class Session:
    """HTTP gegen Authelia wie hinter havora-proxy: Cookies von Hand (Secure über http)."""

    def __init__(self, host):
        self.host = host
        self.cookies = {}

    def request(self, method, path, body=None, headers=None, host=None, port=AUTHELIA):
        # 75 s: Authelia wartet bis 60 s auf das Mail-Relay (clamd lädt
        # Signaturen neu und scannt solange nicht)
        conn = (UnixHTTPConnection(port, timeout=75) if isinstance(port, str)
                else http.client.HTTPConnection(*port, timeout=75))
        h = {"X-Forwarded-Proto": "https", "X-Forwarded-Host": host or self.host, "Host": host or self.host,
             "X-Forwarded-For": "10.77.0.10", "Accept": "application/json"}
        if self.cookies:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        if body is not None and not isinstance(body, (bytes, str)):
            body = json.dumps(body)
            h["Content-Type"] = "application/json"
        h.update(headers or {})
        conn.request(method, path, body=body, headers=h)
        response = conn.getresponse()
        data = response.read()
        for name, value in response.getheaders():
            if name.lower() == "set-cookie":
                key, _, rest = value.partition("=")
                self.cookies[key] = rest.split(";", 1)[0]
        return response.status, dict((k.lower(), v) for k, v in response.getheaders()), data

    def api(self, method, path, body=None, expect=200):
        status, _, data = self.request(method, path, body)
        if status != expect:
            fail(f"{method} {path}: HTTP {status} {data[:300]!r}")
        parsed = json.loads(data or b"{}")
        if isinstance(parsed, dict) and parsed.get("status") not in (None, "OK"):
            fail(f"{method} {path}: {parsed}")
        return parsed.get("data", parsed) if isinstance(parsed, dict) else parsed


def totp(secret, at=None):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    counter = int((at or time.time()) // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    return f"{(struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"


def fresh_totp(secret):
    """Code eines neuen Zeitfensters (Authelia nimmt einen Code nur einmal an)."""
    used = state().get("totp_window")
    while int(time.time() // 30) == used:
        time.sleep(1)
    save(totp_window=int(time.time() // 30))
    return totp(secret)


def samba(*args, stdin=None):
    return subprocess.run(["samba-tool", *args], input=stdin, capture_output=True, text=True, check=True).stdout


def step_users():
    """AD-Nutzer anna (Domain Admins) und bert (normal), mit Mailadresse."""
    d = domain()
    users = state().get("users") or {}
    for name, admin in (("e2e-anna", True), ("e2e-bert", False)):
        password = users.get(name) or ("Hv-" + secrets.token_urlsafe(12) + "9a")
        if name not in samba("user", "list"):
            samba("user", "add", name, "--random-password", f"--mail-address={name}@{d}",
                  f"--given-name={name}")
        samba("user", "setpassword", name, stdin=f"{password}\n{password}\n")
        if admin:
            subprocess.run(["samba-tool", "group", "addmembers", "Domain Admins", name], capture_output=True)
        users[name] = password
    save(users=users)
    print("OK AD-Nutzer e2e-anna (Domain Admins) und e2e-bert angelegt")


def login(user):
    s = Session(f"sso.{domain()}")
    s.api("POST", "/api/firstfactor", {"username": user, "password": state()["users"][user],
                                       "keepMeLoggedIn": False})
    return s


def code_in(message):
    for part in message.walk():
        if part.get_content_type() == "text/plain":
            text = part.get_payload(decode=True).decode(errors="replace")
            match = re.search(r"-{20,}\s+([A-Z0-9]{6,12})\s+-{20,}", text)
            if match:
                return match.group(1)
    return None


MAIL_STATE = Path("/root/mail-e2e.json")


def mail_login(user):
    """IMAP-Anmeldung (Name, Passwort) für das Postfach des Nutzers."""
    address = f"{user}@{domain()}"
    data = json.loads(MAIL_STATE.read_text()) if MAIL_STATE.exists() else {}
    devices = data.get("devices", {})
    if user in devices:
        return address, devices[user]
    out = subprocess.run(["havora-mail", "device-password", address, "--name", f"E2E {user}"],
                         capture_output=True, text=True)
    secret = next((line.split(":", 1)[1].strip() for line in out.stdout.splitlines()
                   if line.strip().startswith("Passwort:")), None)
    if out.returncode == 0 and secret:
        devices[user] = secret
        data["devices"] = devices
        MAIL_STATE.write_text(json.dumps(data))
        return address, secret
    admin = Path("/var/lib/havora/secrets/mail_admin")
    if "device-password" not in subprocess.run(["havora-mail", "--help"], capture_output=True,
                                               text=True).stdout and admin.exists():
        return f"{address}%havora", admin.read_text().strip()
    fail(f"havora-mail device-password {user}: {out.returncode} {out.stdout[-300:]} {out.stderr[-300:]}")


def otc_from_imap(user):
    """Mit havora-mail sendet Authelia über Stalwart: Code aus dem Postfach (ungelesen, neueste zuerst).

    Das AD-Passwort gilt ab havora-mail 0.5 nicht mehr an IMAP (nur
    Geräte-Passwörter), und für ein Geräte-Passwort aus dem Webmailer bräuchte
    es den zweiten Faktor, der hier erst eingerichtet wird. Darum ein
    Geräte-Passwort per `havora-mail device-password` (geteilt mit
    mail-e2e.py über /root/mail-e2e.json). Ab havora-mail 0.7 gibt es keine
    Master-Anmeldung mehr; nur ältere Stände ohne den Befehl melden sich noch
    als Master mit dem Secret mail_admin an."""
    import imaplib
    import socket
    ctx = ssl.create_default_context()
    host = f"mail.{domain()}"

    class Conn(imaplib.IMAP4):
        def open(self, host_="", port=4993, timeout=None):
            self.host, self.port = host_, port
            self.sock = ctx.wrap_socket(socket.create_connection(("127.0.0.1", 4993), timeout=30), server_hostname=host)
            self.file = self.sock.makefile("rb")

    login = mail_login(user)
    deadline = time.time() + 90
    while time.time() < deadline:
        m = Conn(host, 4993)
        m.login(*login)
        m.select("INBOX")
        _, ids = m.search(None, "UNSEEN")
        for i in reversed(ids[0].split()):
            _, data = m.fetch(i, "(BODY.PEEK[])")
            message = email.message_from_bytes(data[0][1])
            code = code_in(message)
            if code:
                m.store(i, "+FLAGS", "\\Seen")
                m.logout()
                return code, message["To"], None
        m.logout()
        time.sleep(3)
    fail(f"keine Mail mit Einmal-Code im Postfach {user} (havora-mail)")


def mail_active():
    return Path("/srv/hv/mail/etc/plan.json").exists()


def otc_from_mail(after, user=None):
    if user and mail_active():
        return otc_from_imap(user)
    deadline = time.time() + 60
    while time.time() < deadline:
        for path in sorted(SINK.glob("*.eml")):
            if path.name <= after:
                continue
            message = email.message_from_bytes(path.read_bytes())
            code = code_in(message)
            if code:
                return code, message["To"], path.name
        time.sleep(1)
    fail("keine Mail mit Einmal-Code im Test-SMTP")


def step_totp(user="e2e-anna"):
    """Erste Anmeldung: Passwort, Code per Mail (Test-SMTP bzw. mit havora-mail im Postfach), TOTP, Anmeldung."""
    s = login(user)
    info = s.api("GET", "/api/state")
    if info.get("authentication_level") != 1:
        fail(f"nach dem Passwort Stufe {info.get('authentication_level')}, erwartet 1")
    last = max((p.name for p in SINK.glob("*.eml")), default="")
    s.api("POST", "/api/user/session/elevation")
    code, to, _ = otc_from_mail(last, user)
    # Adresse aus dem AD (mail), nicht zwingend <user>@
    if f"@{domain()}>" not in (to or "") and not (to or "").endswith(f"@{domain()}"):
        fail(f"Mail an {to}, erwartet eine Adresse @{domain()}")
    s.api("PUT", "/api/user/session/elevation", {"otc": code})
    key = s.api("PUT", "/api/secondfactor/totp/register", {"algorithm": "SHA1", "length": 6, "period": 30})
    secret = key["base32_secret"]
    s.api("POST", "/api/secondfactor/totp/register", {"token": fresh_totp(secret)})
    save(**{f"totp_{user}": secret})
    print(f"OK {user}: Code per Mail an {to}, TOTP eingerichtet")
    s2 = second_factor(user)
    print(f"OK {user}: Anmeldung mit Passwort und TOTP (Stufe {s2.api('GET', '/api/state')['authentication_level']})")


def second_factor(user):
    s = login(user)
    s.api("POST", "/api/secondfactor/totp", {"token": fresh_totp(state()[f"totp_{user}"])})
    if s.api("GET", "/api/state").get("authentication_level") != 2:
        fail(f"{user}: nach TOTP nicht Stufe 2")
    return s


def forward_auth(session, host, path="/"):
    status, headers, _ = session.request("GET", "/api/authz/forward-auth", headers={
        "X-Forwarded-Method": "GET", "X-Forwarded-Proto": "https", "X-Forwarded-Host": host,
        "X-Forwarded-Uri": path, "Accept": "text/html"}, host=host)
    return status, headers


def step_forward_auth():
    d = domain()
    admin = f"admin.{d}"
    status, headers = forward_auth(Session(f"sso.{d}"), admin)
    if status != 302 or not headers.get("location", "").startswith(f"https://sso.{d}/"):
        fail(f"ohne Anmeldung: HTTP {status} {headers.get('location')}, erwartet 302 nach sso")
    print(f"OK Forward-Auth ohne Anmeldung: 302 nach {headers['location'].split('?')[0]}")
    anna = second_factor("e2e-anna")
    status, headers = forward_auth(anna, admin)
    if status != 200 or headers.get("remote-user") != "e2e-anna" or "Domain Admins" not in headers.get("remote-groups", ""):
        fail(f"e2e-anna (2FA, Domain Admins): HTTP {status} {headers.get('remote-user')} {headers.get('remote-groups')}")
    print(f"OK Forward-Auth admin.{d}: e2e-anna mit 2FA → 200, Remote-Groups enthält Domain Admins")
    one = login("e2e-anna")
    status, _ = forward_auth(one, admin)
    if status not in (302, 401):
        fail(f"e2e-anna nur mit Passwort: HTTP {status}, erwartet 302/401 (2FA Pflicht)")
    print(f"OK Forward-Auth nur mit Passwort: HTTP {status} (2FA Pflicht)")


def valkey_scan(path, user, password, pattern):
    """SCAN über den Unix-Socket von Valkey (RESP, ohne valkey-cli auf dem Host): Liste der Schlüssel."""
    def cmd(*args):
        return b"*%d\r\n" % len(args) + b"".join(b"$%d\r\n%s\r\n" % (len(a), a) for a in (x.encode() for x in args))

    def line(f):
        return f.readline().rstrip(b"\r\n")

    def value(f):
        head = line(f)
        kind, rest = head[:1], head[1:]
        if kind == b"-":
            fail(f"Valkey: {rest.decode()}")
        if kind in (b"+", b":"):
            return rest.decode()
        if kind == b"$":
            n = int(rest)
            return None if n < 0 else f.read(n + 2)[:-2].decode()
        if kind == b"*":
            return [value(f) for _ in range(int(rest))]
        fail(f"Valkey: unerwartete Antwort {head[:40]!r}")

    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(10)
        s.connect(path)
        f = s.makefile("rb")
        s.sendall(cmd("AUTH", user, password))
        value(f)
        keys, cursor = [], "0"
        while True:
            s.sendall(cmd("SCAN", cursor, "MATCH", pattern, "COUNT", "1000"))
            cursor, batch = value(f)
            keys += batch
            if cursor == "0":
                return keys


def step_session_valkey(user="e2e-anna"):
    """Sitzungen in Valkey (ab 0.45.0): Socket mit Gruppe, Schlüssel authelia-session:*, Sitzung übersteht den
    Neustart von Authelia; Standards 1h/1h, „Angemeldet bleiben“ aus."""
    import subprocess
    d = domain()
    host = f"start.{d}"  # Regel two_factor für alle Nutzer
    st = subprocess.run(["stat", "-c", "%a %U %G", "/run/havora-valkey"], capture_output=True, text=True).stdout.split()
    if st != ["750", "hv-valkey", "hv-valkey-clients"]:
        fail(f"/run/havora-valkey: {st}, erwartet 750 hv-valkey hv-valkey-clients")
    if subprocess.run(["id", "-nG", "hv-identity"], capture_output=True, text=True).stdout.split().count("hv-valkey-clients") != 1:
        fail("hv-identity nicht in hv-valkey-clients")
    print("OK Socket-Verzeichnis 0750 hv-valkey:hv-valkey-clients, hv-identity in der Gruppe")
    conf = Path("/srv/hv/identity/authelia/configuration.yml").read_text()
    for want in ("inactivity: 1h", "expiration: 1h", "remember_me: -1", "host: \"/run/havora-valkey/valkey.sock\""):
        if want not in conf:
            fail(f"Authelia-Konfiguration ohne {want!r}")
    print("OK Authelia: Inaktivität 1h, Ablauf 1h, „Angemeldet bleiben“ aus, Sitzungen über den Valkey-Socket")
    anna = second_factor(user)
    if forward_auth(anna, host)[0] != 200:
        fail("Forward-Auth nach Anmeldung nicht 200")
    pw = Path("/var/lib/havora/secrets/valkey_identity").read_text().strip()
    keys = valkey_scan("/run/havora-valkey/valkey.sock", "identity", pw, "authelia-session:*")
    if not keys:
        fail("keine Sitzung unter authelia-session:* in Valkey")
    print(f"OK {len(keys)} Sitzung(en) in Valkey (Nutzer identity über den Socket)")
    subprocess.run(["systemctl", "--user", "-M", "hv-identity@", "restart", "havora-identity-authelia.service"],
                   check=True, timeout=300)
    for _ in range(60):
        try:
            status, _ = forward_auth(anna, host)
            if status == 200:
                break
        except OSError:
            pass
        time.sleep(2)
    else:
        fail("Sitzung nach Neustart von Authelia nicht mehr gültig")
    print("OK Sitzung übersteht den Neustart von Authelia (vorher Abmeldung aller Nutzer)")


def step_forward_auth_deny():
    d = domain()
    bert = second_factor("e2e-bert")
    status, _ = forward_auth(bert, f"admin.{d}")
    if status != 403:
        fail(f"e2e-bert (keine Admin-Gruppe) an admin.{d}: HTTP {status}, erwartet 403")
    status, _ = forward_auth(bert, f"wiki.{d}")
    if status != 200:
        fail(f"e2e-bert an wiki.{d}: HTTP {status}, erwartet 200")
    print(f"OK Forward-Auth: e2e-bert an admin.{d} 403, an wiki.{d} 200")


def authorize(s, query):
    """Autorisierung bis zur Rückleitung an den Client; gibt (Location, Zustimmung nötig) zurück."""
    status, headers, _ = s.request("GET", "/api/oidc/authorization?" + query)
    location = headers.get("location", "")
    consent = status in (302, 303) and "/consent/openid" in location
    if consent:
        flow = urllib.parse.parse_qs(urllib.parse.urlparse(location).query)["flow_id"][0]
        s.api("GET", f"/api/oidc/consent?flow_id={flow}")
        answer = s.api("POST", "/api/oidc/consent", {"flow_id": flow, "client_id": CLIENT_ID, "consent": True,
                                                     "pre_configure": True})
        target = urllib.parse.urlparse(answer["redirect_uri"])
        status, headers, _ = s.request("GET", target.path + "?" + target.query)
        location = headers.get("location", "")
    if status not in (302, 303):
        fail(f"Autorisierung: HTTP {status} {location[:200]}")
    return location, consent


def step_oidc():
    """Code-Flow mit PKCE (S256) für den Test-Client havora-e2e aus dem Modul oidctest."""
    d = domain()
    redirect = f"https://e2e-client.{d}/callback"
    client_secret = Path("/var/lib/havora/secrets/oidc_havora_e2e").read_text().strip()
    s = second_factor("e2e-anna")
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    nonce, oauth_state = secrets.token_urlsafe(16), secrets.token_urlsafe(16)
    query = urllib.parse.urlencode({
        "client_id": CLIENT_ID, "response_type": "code", "redirect_uri": redirect,
        "scope": "openid profile email groups", "state": oauth_state, "nonce": nonce,
        "code_challenge": challenge, "code_challenge_method": "S256"})
    # Ohne PKCE weist Authelia ab (nach der Zustimmung, beim Ausstellen des Codes)
    location, consent = authorize(s, re.sub(r"&code_challenge[^&]*", "", query))
    error = urllib.parse.parse_qs(urllib.parse.urlparse(location).query).get("error", [""])[0]
    if not location.startswith(redirect + "?") or not error or "code=" in location:
        fail(f"Anfrage ohne PKCE: {location[:200]}")
    print(f"OK OIDC ohne PKCE abgewiesen ({error})")
    if consent:
        print("OK OIDC Zustimmung erteilt (einmalig, ein Jahr gemerkt)")
    location, consent = authorize(s, query)
    if not location.startswith(redirect + "?"):
        fail(f"Autorisierung: {location[:200]}")
    params = urllib.parse.parse_qs(urllib.parse.urlparse(location).query)
    if params.get("state") != [oauth_state] or "code" not in params:
        fail(f"Rückleitung ohne code bzw. mit falschem state: {sorted(params)}")
    # Token: ohne code_verifier abgewiesen, mit Verifier Tokens
    basic = base64.b64encode(f"{CLIENT_ID}:{client_secret}".encode()).decode()
    form = {"grant_type": "authorization_code", "code": params["code"][0], "redirect_uri": redirect}
    status, _, data = s.request("POST", "/api/oidc/token", urllib.parse.urlencode(form), {
        "Authorization": f"Basic {basic}", "Content-Type": "application/x-www-form-urlencoded"})
    if status == 200:
        fail("Token ohne code_verifier ausgestellt")
    location, consent = authorize(s, query)
    if consent or not location.startswith(redirect + "?"):
        fail(f"zweite Autorisierung (Zustimmung gemerkt): Zustimmung {consent}, {location[:200]}")
    code = urllib.parse.parse_qs(urllib.parse.urlparse(location).query)["code"][0]
    form = {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect, "code_verifier": verifier}
    status, _, data = s.request("POST", "/api/oidc/token", urllib.parse.urlencode(form), {
        "Authorization": f"Basic {basic}", "Content-Type": "application/x-www-form-urlencoded"})
    if status != 200:
        fail(f"Token: HTTP {status} {data[:300]!r}")
    tokens = json.loads(data)
    payload = tokens["id_token"].split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    if claims.get("aud") not in (CLIENT_ID, [CLIENT_ID]) or claims.get("nonce") != nonce:
        fail(f"id_token: aud {claims.get('aud')}, nonce passt {claims.get('nonce') == nonce}")
    if claims.get("iss") != f"https://sso.{d}":
        fail(f"id_token: iss {claims.get('iss')}")
    status, _, data = s.request("GET", "/api/oidc/userinfo", headers={"Authorization": f"Bearer {tokens['access_token']}"})
    info = json.loads(data) if status == 200 else {}
    if info.get("preferred_username") != "e2e-anna" or "Domain Admins" not in info.get("groups", []):
        fail(f"userinfo: HTTP {status} {info}")
    print(f"OK OIDC Code-Flow mit PKCE: id_token (iss {claims['iss']}, aud {CLIENT_ID}), userinfo "
          f"{info['preferred_username']} {info.get('email')}, Gruppen {', '.join(info['groups'])}")


def samadcon_request(method, path, body=None, idp="e2e-anna"):
    """SAMADCON direkt auf 127.0.0.1:9443 wie havora-proxy; idp: Remote-User (None: ohne)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    conn = http.client.HTTPSConnection(*SAMADCON, timeout=90, context=ctx)
    headers = {"Host": f"admin.{domain()}", "Content-Type": "application/json", "X-Forwarded-For": "10.77.0.10"}
    if idp:
        headers["Remote-User"] = idp
    conn.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
    response = conn.getresponse()
    return response.status, response.read()


def step_oidc_denied():
    """Nutzer ohne Gruppe (allowed_groups des Clients havora-e2e-gruppe aus oidctest):
    Authelia weist mit error=access_denied an die Redirect-URI ab, havora-proxy (ab
    0.27.0) fängt die Rückleitung ab und zeigt „Kein Zugang“ mit Gruppe und Link zur
    Startseite, statt sie an die Anwendung weiterzugeben."""
    d = domain()
    client = "havora-e2e-gruppe"
    redirect = f"https://e2e-client.{d}/gruppe/callback"
    s = second_factor("e2e-anna")
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    query = urllib.parse.urlencode({
        "client_id": client, "response_type": "code", "redirect_uri": redirect, "scope": "openid profile",
        "state": secrets.token_urlsafe(16), "nonce": secrets.token_urlsafe(16),
        "code_challenge": challenge, "code_challenge_method": "S256"})
    status, headers, _ = s.request("GET", "/api/oidc/authorization?" + query)
    location = headers.get("location", "")
    params = urllib.parse.parse_qs(urllib.parse.urlparse(location).query)
    if status not in (302, 303) or not location.startswith(redirect + "?") or params.get("error") != ["access_denied"]:
        fail(f"Authelia: HTTP {status}, erwartet Rückleitung mit error=access_denied: {location[:200]}")
    print(f"OK Authelia weist e2e-anna (nicht in havora-e2e-gruppe) ab: {params.get('error_description', [''])[0][:90]}")
    # Rückleitung über Caddy wie im Browser (443 → 10443, SNI des Clients)
    target = urllib.parse.urlparse(location)
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    raw = socket.create_connection(("127.0.0.1", 10443), timeout=30)
    with context.wrap_socket(raw, server_hostname=target.hostname) as tls:
        tls.sendall(f"GET {target.path}?{target.query} HTTP/1.1\r\nHost: {target.hostname}\r\n"
                    "Connection: close\r\nAccept: text/html\r\n\r\n".encode())
        data = b""
        while chunk := tls.recv(65536):
            data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    page = body.decode(errors="replace")
    code = head.split(b" ", 2)[1].decode() if head else "?"
    for want in ("Kein Zugang zu „E2E-Gruppe“", "Mitglieder der Gruppe „havora-e2e-gruppe“",
                 f'<a href="https://start.{d}/">Zur Startseite</a>'):
        if want not in page:
            fail(f"Seite über Caddy: HTTP {code}, {want!r} fehlt: {page[:300]!r}")
    if code != "403":
        fail(f"Seite über Caddy: HTTP {code}, erwartet 403")
    print("OK havora-proxy zeigt „Kein Zugang zu „E2E-Gruppe““ (403) mit Gruppe und Link zur Startseite")


def step_samadcon_without_sso():
    """Notfallweg identity.samadcon.require_sso: false: Anmeldung direkt ohne Remote-User."""
    status, data = samadcon_request("POST", "/api/v1/auth/login",
                                    {"username": "e2e-anna", "password": state()["users"]["e2e-anna"]}, idp=None)
    if status != 200:
        fail(f"SAMADCON ohne Authelia (require_sso: false): HTTP {status} {data[:200]!r}")
    print("OK require_sso: false: Anmeldung direkt auf 127.0.0.1:9443 ohne Authelia möglich (Notfallweg)")


def step_samadcon():
    """SAMADCON direkt auf 127.0.0.1:9443, so wie havora-proxy: Remote-User wie von Authelia.

    Ab 0.6.26 (SAMADCON_PROXY_USER_REQUIRED=1) nimmt SAMADCON keine Anmeldung
    ohne den Benutzer des Identitätsanbieters an.
    """
    host = f"admin.{domain()}"
    request = samadcon_request
    status, data = request("GET", "/")
    if status != 200 or b"<html" not in data.lower():
        fail(f"SAMADCON-Seite: HTTP {status}")
    print(f"OK SAMADCON-Anmeldeseite unter https://127.0.0.1:{SAMADCON[1]}/ (für {host})")
    password = state()["users"]["e2e-anna"]
    status, data = request("POST", "/api/v1/auth/login", {"username": "e2e-anna", "password": password}, idp=None)
    if status != 403 or b"idp_user_missing" not in data:
        fail(f"SAMADCON-Anmeldung ohne Remote-User: HTTP {status} {data[:200]!r}, erwartet 403 idp_user_missing")
    print("OK SAMADCON weist Anmeldung ohne Benutzer von Authelia ab (403 idp_user_missing)")
    status, data = request("POST", "/api/v1/auth/login", {"username": "e2e-anna", "password": password})
    if status != 200:
        fail(f"SAMADCON-Anmeldung e2e-anna: HTTP {status} {data[:300]!r}")
    answer = json.loads(data)
    if answer.get("idp_user") != "e2e-anna":
        fail(f"SAMADCON-Sitzung: idp_user {answer.get('idp_user')!r}, erwartet e2e-anna")
    print(f"OK SAMADCON-Anmeldung mit AD-Konto (Kerberos): {answer.get('principal')}, "
          f"DC {answer.get('domain', {}).get('dc_hostname')}, idp_user {answer.get('idp_user')}")
    status, data = request("POST", "/api/v1/auth/login", {"username": "e2e-anna", "password": "falsch-Passwort-1"})  # gitleaks:allow (absichtlich falsch)
    if status == 200:
        fail("SAMADCON nimmt ein falsches Passwort an")
    print(f"OK SAMADCON weist falsches Passwort ab (HTTP {status})")


def base_dn():
    return "DC=" + ",DC=".join(config().get("identity", {}).get("realm", f"ad.{domain()}").lower().split("."))


def directory_dn(role):
    """DN der OU role (service_accounts, system_groups, reserved …) im Baum, den havora-identity meldet.

    ADR 0052: frisch eingerichtet OU=Havora mit Unter-OUs, ohne Meldung der
    alte Baum (OU=Havora-System, CN=Users). Die Zuordnung kommt aus havora-core
    (havora.directory), damit der Test nicht eine eigene Kopie pflegt.
    """
    from havora import directory
    realm = config().get("identity", {}).get("realm", f"ad.{domain()}").lower()
    return directory.directory_ou(role, realm, directory.state_layout())


def service_account(user, enabled=True):
    """Dienstkonto: in der OU der Dienstkonten, nur Gruppe havora-service-accounts, Passwort läuft nicht ab."""
    out = samba("user", "show", user, "--attributes=memberOf,userAccountControl,userWorkstations")
    dn = re.search(r"^dn: (.*)$", out, re.MULTILINE).group(1)
    ou = directory_dn("service_accounts")
    if dn.lower() != f"CN={user},{ou}".lower():
        fail(f"{user}: {dn}, erwartet in {ou}")
    groups = re.findall(r"^memberOf: (.*)$", out, re.MULTILINE)
    if [g.lower() for g in groups] != [f"CN=havora-service-accounts,{directory_dn('system_groups')}".lower()]:
        fail(f"{user}: Gruppen {groups}, erwartet nur havora-service-accounts")
    flags = int(re.search(r"userAccountControl: (\d+)", out).group(1))
    if not flags & 0x10000:
        fail(f"{user}: Passwort läuft ab (DONT_EXPIRE_PASSWORD fehlt)")
    if bool(flags & 2) == enabled:
        fail(f"{user}: {'deaktiviert' if enabled else 'aktiv'}, erwartet {'aktiv' if enabled else 'deaktiviert'}")
    if "userWorkstations" in out:
        fail(f"{user}: userWorkstations gesetzt (bricht den LDAP-Bind)")


def step_service_account():
    service_account("havora-authelia")
    print("OK Dienstkonto havora-authelia: Gruppe havora-service-accounts, Passwort läuft nicht ab")


def ldap(tool, user, password, *args, stdin=None):
    """ldapsearch/ldapmodify als <user> (UPN) gegen den DC (LDAPS auf 127.0.0.1:10636)."""
    import os
    import tempfile
    realm = config().get("identity", {}).get("realm", f"ad.{domain()}").lower()
    with tempfile.NamedTemporaryFile("w", dir="/root", delete=False) as f:
        f.write(password)   # -y liest die ganze Datei, ohne Zeilenende
    try:
        return subprocess.run([tool, "-x", "-H", "ldaps://127.0.0.1:10636", "-D", f"{user}@{realm}", "-y", f.name,
                               *args], input=stdin, capture_output=True, text=True,
                              env=dict(os.environ, LDAPTLS_REQCERT="never"))
    finally:
        os.unlink(f.name)


def step_ldap_account(name="e2e"):
    """LDAP-Lesekonto havora-ldap-<name> (ldap_accounts): lesen ja, schreiben nein, keine Anmeldung an Authelia."""
    user = f"havora-ldap-{name}"
    password = Path(f"/var/lib/havora/secrets/ldap_{name.replace('-', '_')}").read_text().strip()
    service_account(user)
    found = ldap("ldapsearch", user, password, "-b", base_dn(), "-LLL", "(sAMAccountName=e2e-anna)", "mail")
    if found.returncode != 0 or f"mail: e2e-anna@{domain()}" not in found.stdout:
        fail(f"{user}: ldapsearch gescheitert ({found.returncode}): {found.stderr.strip()[:200]}")
    print(f"OK {user}: Bind und Suche per LDAPS (mail von e2e-anna)")
    for target, attribute in ((f"CN={user},{directory_dn('service_accounts')}", "telephoneNumber"),
                              (f"CN=e2e-anna,CN=Users,{base_dn()}", "description")):
        change = f"dn: {target}\nchangetype: modify\nreplace: {attribute}\n{attribute}: e2e\n"
        result = ldap("ldapmodify", user, password, stdin=change)
        if result.returncode == 0:
            fail(f"{user}: durfte {attribute} an {target.split(',')[0]} schreiben")
        if "Insufficient access" not in result.stderr:
            fail(f"{user}: Schreiben an {target.split(',')[0]} scheiterte anders: {result.stderr.strip()[:200]}")
    print(f"OK {user}: Schreiben verweigert (eigenes Konto, fremdes Konto: Insufficient access)")
    s = Session(f"sso.{domain()}")
    status, _, _ = s.request("POST", "/api/firstfactor", {"username": user, "password": password,
                                                          "keepMeLoggedIn": False})
    if status == 200:
        fail(f"{user}: Anmeldung an Authelia möglich")
    print(f"OK {user}: Anmeldung an Authelia abgewiesen (HTTP {status})")


def step_ldap_disabled(name="e2e"):
    """Modul entfernt: havora-ldap-<name> deaktiviert, Bind scheitert."""
    user = f"havora-ldap-{name}"
    service_account(user, enabled=False)
    password = Path(f"/var/lib/havora/secrets/ldap_{name.replace('-', '_')}").read_text().strip()
    found = ldap("ldapsearch", user, password, "-b", base_dn(), "-LLL", "-s", "base")
    if found.returncode == 0:
        fail(f"{user}: Bind trotz deaktiviertem Konto möglich")
    print(f"OK {user}: deaktiviert, Bind abgewiesen ({found.stderr.strip().splitlines()[0][:80]})")


def mail_after(after, pattern, to=None, timeout=60):
    """Erste Mail im Test-SMTP nach <after>, deren Text <pattern> enthält: (Treffer, Empfänger, Datei) oder None."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        for path in sorted(SINK.glob("*.eml")):
            if path.name <= after:
                continue
            message = email.message_from_bytes(path.read_bytes())
            if to and to not in (message["To"] or ""):
                continue
            for part in message.walk():
                if part.get_content_type() == "text/plain":
                    match = re.search(pattern, part.get_payload(decode=True).decode(errors="replace"))
                    if match:
                        return match.group(1), message["To"], path.name
        time.sleep(1)
    return None


def last_mail():
    return max((p.name for p in SINK.glob("*.eml")), default="")


def new_password():
    return "Hv-" + secrets.token_urlsafe(12) + "7b"


def reset_link(user, timeout=60):
    """"Passwort vergessen?": Link per Mail anfordern, Token aus der Mail (oder None ohne Mail)."""
    last = last_mail()
    s = Session(f"sso.{domain()}")
    # Antwortet immer mit OK (keine Aufzählung der Nutzer)
    s.api("POST", "/api/reset-password/identity/start", {"username": user})
    found = mail_after(last, r"/reset-password/step2\?token=([A-Za-z0-9._~%-]+)", timeout=timeout)
    if not found:
        return None, None, s
    return urllib.parse.unquote(found[0]), found[1], s


def try_reset(s, token, password):
    """Link öffnen (finish) und neues Passwort setzen: (HTTP-Status, Antwort) des ersten gescheiterten Schritts."""
    for path, body in (("/api/reset-password/identity/finish", {"token": token}),
                       ("/api/reset-password", {"password": password})):
        status, _, data = s.request("POST", path, body)
        answer = json.loads(data or b"{}")
        if not succeeded(status, answer):
            return status, dict(answer, step=path)
    return status, answer


def succeeded(status, answer):
    """Erfolg: HTTP 200 ohne KO (Authelia antwortet auf /api/reset-password bei Erfolg mit leerem Körper)."""
    return status == 200 and answer.get("status") != "KO"


def firstfactor_ok(user, password):
    s = Session(f"sso.{domain()}")
    status, _, data = s.request("POST", "/api/firstfactor", {"username": user, "password": password,
                                                             "keepMeLoggedIn": False})
    return status == 200 and json.loads(data or b"{}").get("status") == "OK"


def step_reset(user="e2e-bert"):
    """Normaler Nutzer: Link per Mail, neues Passwort, Anmeldung damit nur mit TOTP, altes Passwort ungültig."""
    old = state()["users"][user]
    token, to, s = reset_link(user)
    if not token:
        fail(f"{user}: keine Mail mit Link zum Zurücksetzen")
    if f"@{domain()}" not in (to or ""):
        fail(f"{user}: Link an {to}")
    print(f"OK {user}: Link zum Zurücksetzen per Mail an {to}")
    password = new_password()
    status, answer = try_reset(s, token, password)
    if not succeeded(status, answer):
        fail(f"{user}: neues Passwort abgewiesen: HTTP {status} {answer}")
    users = state()["users"]
    users[user] = password
    save(users=users)
    print(f"OK {user}: neues Passwort gesetzt")
    # old password allowed period = 0 (smb.conf): sofort ungültig
    if firstfactor_ok(user, old):
        fail(f"{user}: altes Passwort gilt nach dem Zurücksetzen noch")
    print(f"OK {user}: altes Passwort sofort abgewiesen")
    # Link nur einmal gültig
    status, answer = try_reset(Session(f"sso.{domain()}"), token, new_password())
    if succeeded(status, answer):
        fail(f"{user}: Link ein zweites Mal nutzbar")
    print(f"OK {user}: Link nur einmal nutzbar")
    one = login(user)
    if one.api("GET", "/api/state").get("authentication_level") != 1:
        fail(f"{user}: nach dem neuen Passwort nicht Stufe 1")
    status, _ = forward_auth(one, f"wiki.{domain()}")
    if status == 404:
        # Über havora-proxy ist /api/authz nicht veröffentlicht: Stufe 1 genügt
        print(f"OK {user}: mit neuem Passwort nur Stufe 1 (2FA fehlt)")
    elif status not in (302, 401):
        fail(f"{user}: nur mit neuem Passwort HTTP {status} an wiki.{domain()}, erwartet 302/401 (2FA)")
    else:
        print(f"OK {user}: mit neuem Passwort Stufe 1, ohne TOTP kein Zugang (HTTP {status})")
    s2 = second_factor(user)
    print(f"OK {user}: Anmeldung mit neuem Passwort und TOTP (Stufe {s2.api('GET', '/api/state')['authentication_level']})")


def step_reset_denied(user, mail="yes"):
    """Admin bzw. Dienstkonto: Zurücksetzen über Authelia scheitert, altes Passwort gilt weiter.

    mail=yes: Authelia findet das Konto (Admin) und schickt den Link, das AD
    weist das Setzen ab. mail=no: Authelia findet das Konto gar nicht
    (Dienstkonto), es kommt keine Mail.
    """
    token, to, s = reset_link(user, timeout=60 if mail == "yes" else 20)
    if mail == "no":
        if token:
            fail(f"{user}: Link zum Zurücksetzen an {to} verschickt")
        status, _, data = s.request("POST", "/api/reset-password", {"password": new_password()})
        if succeeded(status, json.loads(data or b"{}")):
            fail(f"{user}: Passwort ohne Link gesetzt")
        print(f"OK {user}: keine Mail, kein Zurücksetzen ohne Link")
        return
    if not token:
        fail(f"{user}: keine Mail mit Link (erwartet: Link kommt, Setzen scheitert)")
    status, answer = try_reset(s, token, new_password())
    if succeeded(status, answer):
        fail(f"{user}: Passwort über Authelia zurückgesetzt")
    print(f"OK {user}: Link kam an {to}, neues Passwort abgewiesen ({answer.get('message')})")
    password = state().get("users", {}).get(user)
    if password and not firstfactor_ok(user, password):
        fail(f"{user}: altes Passwort gilt nicht mehr")
    if password:
        print(f"OK {user}: altes Passwort gilt weiter")


def step_reset_length(user="e2e-bert"):
    """Richtlinie beim Zurücksetzen: 11 Zeichen abgewiesen, 12 Zeichen mit Komplexität angenommen."""
    token, _, s = reset_link(user)
    if not token:
        fail(f"{user}: keine Mail mit Link")
    s.api("POST", "/api/reset-password/identity/finish", {"token": token})
    short = "Kurz-Pass-1"   # 11 Zeichen, komplex
    status, _, data = s.request("POST", "/api/reset-password", {"password": short})
    if succeeded(status, json.loads(data or b"{}")):
        fail(f"{user}: Passwort mit 11 Zeichen angenommen")
    print(f"OK {user}: Passwort mit 11 Zeichen abgewiesen ({json.loads(data or b'{}').get('message')})")
    password = "Lang-Pass-12"   # 12 Zeichen, komplex
    status, _, data = s.request("POST", "/api/reset-password", {"password": password})
    if not succeeded(status, json.loads(data or b"{}")):
        fail(f"{user}: Passwort mit 12 Zeichen abgewiesen: {data[:200]!r}")
    users = state()["users"]
    users[user] = password
    save(users=users)
    second_factor(user)
    print(f"OK {user}: Passwort mit 12 Zeichen angenommen, Anmeldung damit und mit TOTP")


def step_change(user="e2e-bert"):
    """Angemeldet: Passwort ändern (Code per Mail, altes und neues Passwort), danach Anmeldung mit TOTP."""
    s = second_factor(user)
    old = state()["users"][user]
    last = last_mail()
    s.api("POST", "/api/user/session/elevation")
    code, _, _ = otc_from_mail(last, user)
    s.api("PUT", "/api/user/session/elevation", {"otc": code})
    password = new_password()
    status, _, data = s.request("POST", "/api/change-password", {"username": user, "old_password": "falsch-" + old,
                                                                  "new_password": password})
    if succeeded(status, json.loads(data or b"{}")):
        fail(f"{user}: Passwort mit falschem altem Passwort geändert")
    s.api("POST", "/api/change-password", {"username": user, "old_password": old, "new_password": password})
    users = state()["users"]
    users[user] = password
    save(users=users)
    if firstfactor_ok(user, old):
        fail(f"{user}: altes Passwort gilt nach dem Ändern noch")
    s2 = second_factor(user)
    print(f"OK {user}: Passwort geändert (Code per Mail, falsches altes Passwort abgewiesen), Anmeldung mit "
          f"neuem Passwort und TOTP (Stufe {s2.api('GET', '/api/state')['authentication_level']})")


def step_change_denied(user):
    """Admin: Passwort ändern über Authelia scheitert (Recht fehlt), altes Passwort gilt weiter."""
    s = second_factor(user)
    old = state()["users"][user]
    last = last_mail()
    s.api("POST", "/api/user/session/elevation")
    code, _, _ = otc_from_mail(last, user)
    s.api("PUT", "/api/user/session/elevation", {"otc": code})
    status, _, data = s.request("POST", "/api/change-password", {"username": user, "old_password": old,
                                                                  "new_password": new_password()})
    answer = json.loads(data or b"{}")
    if succeeded(status, answer):
        fail(f"{user}: Passwort über Authelia geändert")
    if not firstfactor_ok(user, old):
        fail(f"{user}: altes Passwort gilt nicht mehr")
    print(f"OK {user}: Passwort ändern abgewiesen ({answer.get('message')}), altes Passwort gilt weiter")


def step_login_denied(user):
    """Passwortwechsel ausstehend (pwdLastSet=0): Anmeldung an Authelia mit dem bisherigen Passwort scheitert."""
    password = state()["users"][user]
    if firstfactor_ok(user, password):
        fail(f"{user}: Anmeldung trotz ausstehendem Passwortwechsel")
    print(f"OK {user}: Anmeldung mit dem bisherigen Passwort abgewiesen (Wechsel ausstehend)")


def mail_parts(path):
    message = email.message_from_bytes(path.read_bytes())
    parts = {}
    for part in message.walk():
        if part.get_content_type() in ("text/plain", "text/html"):
            parts[part.get_content_type()] = part.get_payload(decode=True).decode(errors="replace")
    return message, parts


def step_mails_de():
    """Alle Mails im Test-SMTP deutsch, ohne Authelia-Branding; je Art mindestens eine (Code, Link, Hinweis)."""
    kinds = {"Bestätigungscode": "Einmal-Code", "Passwort zurücksetzen": "Link (Passwort vergessen)",
             "Ihr Passwort wurde zurückgesetzt": "Hinweis Passwort zurückgesetzt",
             "zweiter Faktor hinzugefügt": "Hinweis zweiter Faktor"}
    seen, count = set(), 0
    name = config()["customer"]["name"]
    for path in sorted(SINK.glob("*.eml")):
        message, parts = mail_parts(path)
        text, html = parts.get("text/plain", ""), parts.get("text/html", "")
        count += 1
        for bad in ("Powered by", "Authelia", "Hi ", "This notification"):
            if bad in text or bad in html:
                fail(f"{path.name}: enthält {bad!r} (Betreff {message['Subject']})")
        if not text.startswith(name) or "Hallo " not in text:
            fail(f"{path.name}: Text nicht deutsch bzw. ohne Kundennamen: {text[:80]!r}")
        if html and ("static/media/logo.png" not in html or "#1E3A5F" not in html or name not in html):
            fail(f"{path.name}: HTML ohne Logo, Markenfarbe oder Kundennamen")
        if message["Subject"] != f"[{name}] Ihr Benutzerkonto":
            fail(f"{path.name}: Betreff {message['Subject']!r}")
        for key in kinds:
            if key in text:
                seen.add(key)
    missing = [kinds[k] for k in kinds if k not in seen]
    if missing:
        fail(f"keine deutsche Mail für: {', '.join(missing)}")
    print(f"OK {count} Mails deutsch, Betreff [{name}] Ihr Benutzerkonto, kein Authelia-Branding, HTML mit Logo "
          f"und Markenfarbe; Arten: {', '.join(kinds.values())}")


# --- Reservierte Namen havora-* (scripts/reserved) --------------------------

RESERVED_SCRIPT = "/usr/share/havora/modules/identity/scripts/reserved"


def reserved_status():
    """Statuszeile nach einer frischen Prüfung (Timer-Dienst sofort laufen lassen)."""
    subprocess.run(["systemctl", "start", "havora-identity-reserved.service"], check=True, capture_output=True)
    return subprocess.run(["python3", RESERVED_SCRIPT, "status"], capture_output=True, text=True,
                          check=True).stdout.strip()


def step_reserved_placeholder(name="havora-admin"):
    """Platzhalter in der OU reservierter Namen: deaktiviert, samba-tool legt den Namen nicht doppelt an, Löschen über LDAP verweigert."""
    ou = directory_dn("reserved")
    out = samba("user", "show", name, "--attributes=userAccountControl,description")
    dn = re.search(r"^dn: (.*)$", out, re.MULTILINE).group(1)
    if dn.lower() != f"CN={name},{ou}".lower():
        fail(f"Platzhalter {name}: {dn}, erwartet in {ou}")
    if not int(re.search(r"^userAccountControl: (\d+)", out, re.MULTILINE).group(1)) & 2:
        fail(f"Platzhalter {name} ist nicht deaktiviert")
    print(f"OK Platzhalter {dn} deaktiviert")
    for variant in (name, name.upper()):
        add = subprocess.run(["samba-tool", "user", "add", variant, "--random-password"], capture_output=True, text=True)
        if add.returncode == 0:
            fail(f"samba-tool user add {variant} gelang trotz Platzhalter")
    print(f"OK samba-tool user add {name} / {name.upper()} abgewiesen (Name vergeben)")
    # Über LDAP als Domänen-Admin (e2e-anna): Löschschutz per Deny-ACE
    anna = state()["users"]["e2e-anna"]
    for target in (["user", "delete", name], ["ou", "delete", ou.removesuffix("," + base_dn()), "--force-subtree-delete"]):
        done = subprocess.run(["samba-tool", *target, "-H", "ldap://127.0.0.1", f"-Ue2e-anna%{anna}"],
                              capture_output=True, text=True)
        if done.returncode == 0:
            fail(f"samba-tool {' '.join(target)} über LDAP als e2e-anna gelang (Löschschutz fehlt)")
        if "insufficient" not in (done.stderr + done.stdout).lower():
            fail(f"samba-tool {' '.join(target)}: unerwarteter Fehler {(done.stderr or done.stdout)[-300:]!r}")
    if name not in samba("user", "list"):
        fail(f"Platzhalter {name} ist weg")
    print("OK Löschen von Platzhalter und OU über LDAP als Domänen-Admin verweigert (Deny-ACE)")
    line = reserved_status()
    if not line.startswith("0 "):
        fail(f"Status mit Platzhaltern nicht OK: {line}")
    print(f"OK Status: {line}")


def step_reserved_conflict():
    """Fremde Konten mit reserviertem Namen bzw. reservierter Mail: Authelia findet sie nicht, Status CRIT; dann aufräumen."""
    d = domain()
    password = "Hv-" + secrets.token_urlsafe(12) + "9a"
    accounts = {"havora-e2e": f"e2e-x@{d}", "e2e-havx": f"havora-x@{d}"}
    for name, mail in accounts.items():
        subprocess.run(["samba-tool", "user", "delete", name], capture_output=True)
        samba("user", "add", name, "--random-password", f"--mail-address={mail}")
        samba("user", "setpassword", name, stdin=f"{password}\n{password}\n")
    for name, mail in accounts.items():
        if firstfactor_ok(name, password) or firstfactor_ok(mail, password):
            fail(f"{name} ({mail}) meldet sich an Authelia an (ldap_user_filter fehlt?)")
    print("OK havora-e2e und e2e-havx (Mail havora-x@) finden an Authelia keine Anmeldung")
    line = reserved_status()
    if not line.startswith("2 ") or "CN=havora-e2e," not in line or "havora-x@" not in line:
        fail(f"Status nicht CRIT mit beiden Objekten: {line}")
    print(f"OK Status CRIT: {line[:200]}")
    shown = subprocess.run(["havora", "status"], capture_output=True, text=True).stdout
    if "e2e-havx" not in shown:
        fail("havora status nennt e2e-havx nicht")
    print("OK havora status nennt das Objekt")


def step_reserved_cleanup():
    """Testkonten löschen, Status wieder OK (nichts wird automatisch gelöscht)."""
    for name in ("havora-e2e", "e2e-havx"):
        subprocess.run(["samba-tool", "user", "delete", name], capture_output=True)
    line = reserved_status()
    if not line.startswith("0 "):
        fail(f"Status nach dem Aufräumen nicht OK: {line}")
    print(f"OK aufgeräumt, Status: {line}")


def step_system_ou(*extra):
    """Dienstkonten in der OU der Dienstkonten (ab 0.24.0, Baum nach ADR 0052): keines außerhalb, ACEs mitgezogen.

    extra: weitere Konten, die da sein müssen (z. B. havora-adressbuch).
    """
    ou = directory_dn("service_accounts")
    out = subprocess.run(["ldbsearch", "-H", "/var/lib/samba/private/sam.ldb",
                          "(&(objectClass=user)(|(sAMAccountName=havora-authelia)(sAMAccountName=havora-ldap-*)"
                          "(memberOf=CN=havora-service-accounts," + directory_dn("system_groups") + ")"
                          + "".join(f"(sAMAccountName={n})" for n in extra) + "))", "sAMAccountName"],
                         capture_output=True, text=True, check=True).stdout
    found = dict(zip(re.findall(r"^sAMAccountName: (.*)$", out, re.MULTILINE),
                     re.findall(r"^dn: (.*)$", out, re.MULTILINE)))
    missing = [n for n in ("havora-authelia", *extra) if n not in found]
    if missing:
        fail(f"Dienstkonten fehlen: {missing}")
    outside = {n: dn for n, dn in found.items() if n.startswith("havora-") and not dn.lower().endswith(ou.lower())}
    if outside:
        fail(f"Dienstkonten außerhalb von {ou}: {outside}")
    sid = re.search(r"^objectSid: (.*)$", samba("user", "show", "havora-authelia", "--attributes=objectSid"),
                    re.MULTILINE).group(1)
    # Explizite ACEs von scripts/accounts bzw. reset-acl (nur deren Konten)
    for name in sorted(found):
        if not (name == "havora-authelia" or name.startswith("havora-ldap-")):
            continue
        sddl = samba("dsacl", "get", f"--objectdn={found[name]}").lower()
        # Samba gibt die Rechte in eigener Reihenfolge aus (SWWPCR statt WPSWCR)
        self_deny = {r[i:i + 2] for r in re.findall(r"\(d;;([a-z]+);;;ps\)", sddl) for i in range(0, len(r), 2)}
        if not {"wp", "sw", "cr"} <= self_deny and "(d;;0x" not in sddl:
            fail(f"{name}: Schreibschutz für SELF fehlt nach dem Verschieben")
        if f"(od;;cr;00299570-246d-11d0-a768-00aa006e0529;;{sid.lower()})" not in sddl:
            fail(f"{name}: Deny 'Kennwort zurücksetzen' für havora-authelia fehlt nach dem Verschieben")
    print(f"OK Dienstkonten in {ou}: {', '.join(sorted(found))}; Schreibschutz und Reset-Deny vorhanden")


DC_BACKUP = Path("/srv/hv/identity/dc-backup")
DC_ARCHIVE = DC_BACKUP / "samba-backup.tar.bz2"


def in_samba(*args):
    """Befehl im Container havora-identity-samba (als hv-identity, wie das Checkmk-Plugin)."""
    uid = subprocess.run(["id", "-u", "hv-identity"], capture_output=True, text=True, check=True).stdout.strip()
    return subprocess.run(["runuser", "-u", "hv-identity", "--", "env", f"XDG_RUNTIME_DIR=/run/user/{uid}",
                           f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus", "podman", "exec",
                           "havora-identity-samba", *args], capture_output=True, text=True, cwd="/")


def dc_backup_run():
    result = subprocess.run(["systemctl", "start", "havora-identity-dc-backup.service"], capture_output=True,
                            text=True, timeout=1800)
    if result.returncode != 0:
        log = subprocess.run(["journalctl", "-u", "havora-identity-dc-backup.service", "-n", "20", "--no-pager"],
                             capture_output=True, text=True).stdout
        fail(f"havora-identity-dc-backup.service: {result.stderr.strip()}\n{log}")
    entries = sorted(p.name for p in DC_BACKUP.iterdir())
    if entries != [DC_ARCHIVE.name]:
        fail(f"{DC_BACKUP}: erwartet nur {DC_ARCHIVE.name}, gefunden {entries}")
    st = DC_ARCHIVE.stat()
    if st.st_size <= 0:
        fail(f"{DC_ARCHIVE} ist leer")
    import tarfile
    with tarfile.open(DC_ARCHIVE, "r:bz2") as tar:
        names = {n.lstrip("./") for n in tar.getnames()}
    missing = {"private/sam.ldb", "private/secrets.ldb", "sysvol.tar.gz", "backup.txt"} - names
    if missing:
        fail(f"im Archiv fehlt {sorted(missing)}")
    return st


def step_dc_backup():
    """Dataset, Konto, Timer; zwei Läufe: genau ein Archiv, beim zweiten ersetzt."""
    def prop(name):
        return subprocess.run(["zfs", "get", "-H", "-o", "value", name, "rpool/hv/identity/dc-backup"],
                              capture_output=True, text=True, check=True).stdout.strip()
    if (prop("recordsize"), prop("com.sun:auto-snapshot:frequent")) != ("1M", "false") or \
            prop("com.sun:auto-snapshot") == "false" or prop("mounted") != "yes":
        fail("Dataset rpool/hv/identity/dc-backup: recordsize 1M, ohne frequent, sonst mit Snapshots erwartet")
    print(f"OK Dataset rpool/hv/identity/dc-backup (recordsize 1M, bashclub:zsync={prop('bashclub:zsync')})")
    if "havora-backup" not in samba("group", "listmembers", "Domain Admins").split():
        fail("havora-backup nicht in Domain Admins")
    if "havora-backup" not in samba("group", "listmembers", "havora-service-accounts").split():
        fail("havora-backup nicht in havora-service-accounts")
    print("OK Dienstkonto havora-backup (Domain Admins, havora-service-accounts)")
    if subprocess.run(["systemctl", "is-active", "-q", "havora-identity-dc-backup.timer"]).returncode != 0:
        fail("havora-identity-dc-backup.timer nicht aktiv")
    first = dc_backup_run()
    print(f"OK erster Lauf: {DC_ARCHIVE} ({first.st_size} Byte), Archiv vollständig")
    seen = in_samba("ls", "/var/lib/samba/backups/")
    if seen.returncode != 0 or seen.stdout.split() != [DC_ARCHIVE.name]:
        fail(f"im Container /var/lib/samba/backups: {seen.stdout.strip()} {seen.stderr.strip()}")
    print("OK im Container unter /var/lib/samba/backups (Pfad des Checkmk-Plugins)")
    time.sleep(2)
    second = dc_backup_run()
    if second.st_ino == first.st_ino or second.st_mtime <= first.st_mtime:
        fail("zweiter Lauf hat das Archiv nicht ersetzt")
    print(f"OK zweiter Lauf ersetzt das Archiv (neue Datei, {second.st_size} Byte), weiter genau eins")
    line = subprocess.run(["sh", "/usr/share/havora/modules/identity/scripts/dc-backup-status"],
                          capture_output=True, text=True).stdout.strip()
    if not line.startswith('0 "Identity_DC_Backup"'):
        fail(f"Status: {line}")
    print(f"OK Status: {line}")


def main():
    steps = {"users": step_users, "totp": step_totp, "forward-auth": step_forward_auth,
             "forward-auth-deny": step_forward_auth_deny, "session-valkey": lambda: step_session_valkey(*sys.argv[2:3]), "oidc": step_oidc, "oidc-denied": step_oidc_denied, "samadcon": step_samadcon, "samadcon-without-sso": step_samadcon_without_sso,
             "service-account": step_service_account,
             "system-ou": lambda: step_system_ou(*sys.argv[2:]),
             "reserved-placeholder": lambda: step_reserved_placeholder(*sys.argv[2:3]),
             "reserved-conflict": step_reserved_conflict, "reserved-cleanup": step_reserved_cleanup,
             "ldap-account": lambda: step_ldap_account(*sys.argv[2:3]),
             "ldap-disabled": lambda: step_ldap_disabled(*sys.argv[2:3]),
             "login": lambda: print("OK Anmeldung mit TOTP: Stufe "
                                    f"{second_factor('e2e-anna').api('GET', '/api/state')['authentication_level']}"),
             "totp-bert": lambda: step_totp("e2e-bert"),
             "reset": lambda: step_reset(*sys.argv[2:3]),
             "reset-denied": lambda: step_reset_denied(*sys.argv[2:4]),
             "change": lambda: step_change(*sys.argv[2:3]),
             "change-denied": lambda: step_change_denied(sys.argv[2]),
             "reset-length": lambda: step_reset_length(*sys.argv[2:3]),
             "login-denied": lambda: step_login_denied(sys.argv[2]),
             "mails-de": step_mails_de, "dc-backup": step_dc_backup}
    steps[sys.argv[1]]()


if __name__ == "__main__":
    main()
