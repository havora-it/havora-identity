#!/usr/bin/python3
"""E2E Einladungslink (havora-identity ab 0.23.0, aufgerufen aus invite-run.sh): Prüfungen auf dem Testserver als root.

Schritte, die den Link öffnen, laufen im Namespace extern (öffentlicher
Client, E2E_SOURCE) über Caddy an 192.0.2.1:443 mit SNI start.<domain>,
geprüft gegen die Wurzel von Pebble. Formulare wie ein Browser (Cookie,
CSRF-Feld, Origin), TOTP mit pyotp. Zustand in /root/invite-e2e.json
(Links, nur für die Prüfung), Passwort und TOTP für identity-e2e.py bzw.
mail-e2e.py in /root/identity-e2e.json.

Aufruf: invite-checks.py <schritt> [args]; Ausgabe ohne Token, Passwörter und Schlüssel.
"""
import grp
import html
import http.client
import importlib.machinery
import importlib.util
import json
import os
import re
import secrets
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

import pyotp

STATE = Path("/root/invite-e2e.json")
IDSTATE = Path("/root/identity-e2e.json")
CA = os.environ.get("E2E_CA", "/root/e2e-acme-root.pem")
CONNECT = os.environ.get("E2E_CONNECT", "192.0.2.1")
SOURCE = os.environ.get("E2E_SOURCE")
STORE = Path("/srv/hv/identity/invite/invites")
DB = "/srv/hv/identity/authelia/db.sqlite3"


def fail(text):
    print(f"FEHLER {text}")
    sys.exit(1)


def ok(text):
    print(f"OK {text}")


def ident():
    loader = importlib.machinery.SourceFileLoader("identity_e2e", "/root/e2e/identity-e2e.py")
    spec = importlib.util.spec_from_loader("identity_e2e", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def domain():
    import yaml
    return yaml.safe_load(Path("/var/lib/havora/havora.yaml").read_text())["domain"]["primary"]


def load(path):
    return json.loads(path.read_text()) if path.exists() else {}


def store(path, data):
    path.write_text(json.dumps(data))
    path.chmod(0o600)


def run(*cmd, check=True, stdin=""):
    r = subprocess.run(cmd, input=stdin, capture_output=True, text=True)
    if check and r.returncode:
        fail(f"{' '.join(cmd[:5])}: Exit {r.returncode}: {(r.stderr or r.stdout).strip()[-400:]}")
    return r


def host():
    return f"start.{domain()}"


class Browser:
    """HTTPS an CONNECT:443 mit SNI start.<domain>, Cookies, ohne Weiterleitungen zu folgen."""

    def __init__(self, source=SOURCE):
        self.cookies, self.source, self.policy = {}, source, None

    def request(self, method, path, form=None, origin=True):
        ctx = ssl.create_default_context(cafile=CA)
        raw = socket.create_connection((CONNECT, 443), timeout=30,
                                       source_address=(self.source, 0) if self.source else None)
        conn = http.client.HTTPSConnection(CONNECT, 443, context=ctx, timeout=30)
        conn.sock = ctx.wrap_socket(raw, server_hostname=host())
        h = {"Host": host(), "Accept": "text/html", "User-Agent": "havora-e2e"}
        if self.cookies:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        body = None
        if form is not None:
            body = urllib.parse.urlencode(form)
            h["Content-Type"] = "application/x-www-form-urlencoded"
            if origin:
                # Wie Chrome/Firefox: Unter Referrer-Policy no-referrer der
                # Seite schickt ein Formular Origin: null (04.12.: so wies
                # der Dienst jeden POST ab, die Prüfung hier sah es nicht)
                h["Origin"] = "null" if self.policy == "no-referrer" else f"https://{host()}"
        conn.request(method, path, body=body, headers=h)
        r = conn.getresponse()
        data = r.read().decode(errors="replace")
        headers = r.getheaders()
        if method == "GET" and r.status == 200:
            self.policy = next((v.strip().lower() for k, v in headers if k.lower() == "referrer-policy"), None)
        # Alle CSP-Kopfzeilen: Der Browser wendet jede an, das dict unten
        # behielte nur die letzte (04.12.: form-action 'none' der Startseite)
        self.csp = [v for k, v in headers if k.lower() == "content-security-policy"]
        for name, value in headers:
            if name.lower() == "set-cookie":
                key, _, rest = value.partition("=")
                value_only = rest.split(";", 1)[0]
                if "Max-Age=0" in rest:
                    self.cookies.pop(key, None)
                else:
                    self.cookies[key] = value_only
        return r.status, {k.lower(): v for k, v in headers}, data


def field(page, name):
    found = re.search(rf'name="{name}" value="([^"]*)"', page)
    return html.unescape(found.group(1)) if found else None


def new_password():
    return "Neues Passwort " + secrets.token_hex(4) + " 7!"


def link_of(output):
    found = re.search(r"https://\S+/i/[A-Za-z0-9_-]{43}", output)
    return found.group(0) if found else None


# --- Schritte auf dem Server ----------------------------------------------------

def step_service():
    """Beide Container healthy, nur Unix-Socket (kein Port 9092), öffentlicher Teil ohne Geheimnisse, Route bei Caddy."""
    st = run("havora", "status", "--json").stdout
    for comp in ("invite", "invite-helper"):
        c = next((c for c in json.loads(st)["containers"] if c["service"] == "identity" and c["component"] == comp),
                 None)
        if not c or c["health"] != "healthy":
            fail(f"havora-identity-{comp} nicht healthy: {c}")
    public = Path("/srv/hv/identity/invite.json").read_text()
    if "password" in public or "encryption_key" in public:
        fail("Geheimnis in der Konfiguration des öffentlichen Teils")
    mounts = run("systemd-run", "--quiet", "--machine=hv-identity@", "--user", "--pipe", "--wait", "podman",
                 "inspect", "-f", "{{range .Mounts}}{{.Source}} {{end}}", "havora-identity-invite").stdout
    sources = mounts.split()
    if any(s in ("/srv/hv/identity/authelia", "/srv/hv/identity/invite") or "helper.json" in s for s in sources):
        fail(f"öffentlicher Teil hat zu viel eingehängt: {mounts}")
    hmode = oct(os.stat("/srv/hv/identity/invite-helper.json").st_mode & 0o777)
    sock = oct(os.stat("/srv/hv/identity/invite-socket/helper.sock").st_mode & 0o777)
    if hmode != "0o600":
        fail(f"invite-helper.json {hmode}")
    listen = run("ss", "-Htlnp").stdout
    lines = [line for line in listen.splitlines() if ":9092 " in line]
    if lines:
        fail(f"Port 9092 offen (ab 0.40.0 nur Unix-Socket): {lines}")
    rundir = os.stat("/run/havora-proxy/identity")
    if (oct(rundir.st_mode & 0o7777) != "0o750" or grp.getgrgid(rundir.st_gid).gr_name != "hv-proxy"
            or not stat.S_ISSOCK(os.stat("/run/havora-proxy/identity/invite.sock").st_mode)):
        fail("Socket /run/havora-proxy/identity/invite.sock bzw. Verzeichnis (0750 hv-identity:hv-proxy) fehlt")
    # Andere lokale Nutzer kommen nicht an den Socket (nobody), Caddy schon (über Caddy geprüft unten)
    probe = run("runuser", "-u", "nobody", "--", "python3", "-c",
                "import socket; s=socket.socket(socket.AF_UNIX); s.connect('/run/havora-proxy/identity/invite.sock')",
                check=False)
    if probe.returncode == 0:
        fail("nobody erreicht den Socket der Willkommensseite")
    mode = oct(os.stat("/srv/hv/identity/invite.json").st_mode & 0o777)
    # Ab 0.27.0 legt havora-proxy die Site start.<domain> an, identity hängt
    # seinen Teil unter proxy.d/start/ ein
    caddy = Path("/etc/havora/proxy.d/start/identity.caddy").read_text()
    if ("reverse_proxy unix//run/havora-proxy/identity/invite.sock" not in caddy or "log_skip /i/*" not in caddy or "havora-ratelimit" not in caddy
            or "__Host-havora_invite" not in caddy):
        fail("Route start.<domain> fehlt")
    acct = run("samba-tool", "user", "show", "havora-invite").stdout
    if "havora-service-accounts" not in acct:
        fail("Dienstkonto havora-invite fehlt bzw. nicht in havora-service-accounts")
    ok(f"invite und invite-helper healthy, nur Unix-Socket (nobody abgewiesen); öffentlicher Teil ohne Geheimnisse und ohne "
       f"Authelia/Ablage ({mounts.strip()}), invite.json {mode}, invite-helper.json {hmode}, Socket {sock}; "
       f"Dienstkonto havora-invite; Route start.{domain()} (Rate-Limit, log_skip /i/*)")


def step_create(user, *extra):
    """user invite <user>: Link (stdout, kein Terminal), Status offen, nur SHA-256 abgelegt."""
    r = run("havora-identity", "user", "invite", user, *extra)
    link = link_of(r.stdout)
    if not link or not link.startswith(f"https://start.{domain()}/i/"):
        fail(f"kein Link in der Ausgabe: {r.stdout[:200]} {r.stderr[:300]}")
    token = link.rsplit("/", 1)[1]
    files = list(STORE.glob("*.json"))
    import hashlib
    digest = hashlib.sha256(token.encode()).hexdigest()
    if not (STORE / f"{digest}.json").exists():
        fail("Einladung nicht unter dem SHA-256 abgelegt")
    if any(token in f.read_text() for f in files):
        fail("Token im Klartext abgelegt")
    status = run("havora-identity", "user", "status", user).stdout.splitlines()[1].split()
    if not status[4].startswith("offen-bis-"):
        fail(f"user status: {status}")
    data = load(STATE)
    data[user] = link
    store(STATE, data)
    ok(f"{user}: Einladung angelegt ({' '.join(extra) or 'Standard 7 Tage'}), Status {status[4]}, nur SHA-256 "
       f"abgelegt ({oct((STORE / f'{digest}.json').stat().st_mode & 0o777)})")


def step_old_totp(user):
    """Vorab erzeugten TOTP aus dem Einrichtungsblatt merken (für „ersetzt“)."""
    pdf = f"/dev/shm/e2e-{user}.pdf"
    if os.path.exists(pdf):
        os.remove(pdf)
    run("havora-identity", "user", "sheet", user, "-o", pdf)
    with tempfile.TemporaryDirectory(dir="/dev/shm") as d:
        run("pdftoppm", "-r", "200", "-png", pdf, f"{d}/s")
        uri = run("zbarimg", "--raw", "-q", *sorted(str(p) for p in Path(d).glob("s*.png"))).stdout.strip()
    os.remove(pdf)
    secret = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(uri).query))["secret"]
    data = load(STATE)
    data[f"old_totp_{user}"] = secret
    store(STATE, data)
    st = run("havora-identity", "user", "status", user).stdout.splitlines()[1].split()
    ok(f"{user}: vorab erzeugter TOTP vom Blatt gemerkt (TOTP {st[3]})")


def one_csp(b, where):
    """Genau eine CSP, und die lässt das Formular an dieselbe Adresse zu."""
    if len(b.csp) != 1 or "form-action 'self'" not in b.csp[0]:
        fail(f"{where}: CSP {b.csp}")


def redeem(user, browser=None, password=None, resume=False):
    """Ganzer Ablauf im Browser; gibt (Passwort, TOTP-Schlüssel, Fertig-Seite) zurück."""
    link = load(STATE)[user]
    b = browser or Browser()
    path = urllib.parse.urlsplit(link).path
    status, headers, page = b.request("GET", path)
    if status != 303 or headers.get("location") != "/":
        fail(f"Link: HTTP {status} {page[:200]}")
    csp = headers.get("content-security-policy", "")
    if "default-src 'none'" not in csp or "script" in csp:
        fail(f"CSP: {csp}")
    if headers.get("referrer-policy") != "no-referrer":
        fail(f"Referrer-Policy: {headers.get('referrer-policy')}")
    cookie = headers.get("set-cookie", "")
    if not all(x in cookie for x in ("__Host-havora_invite=", "Secure", "HttpOnly", "SameSite=Strict")):
        fail(f"Cookie: {cookie.split('=')[0]} …")
    status, _, page = b.request("GET", "/")
    csrf = field(page, "csrf")
    if status != 200 or not csrf or "Neues Passwort" not in page or user not in page:
        fail(f"Passwortseite: {status} {page[:300]}")
    one_csp(b, "Passwortseite")
    # ohne CSRF-Feld bzw. mit fremdem Origin abgewiesen
    password = password or new_password()
    form = {"csrf": csrf, "username": user, "password": password, "password2": password}
    if b.request("POST", "/password", dict(form, csrf="x"))[0] != 400:
        fail("ohne gültiges CSRF-Feld angenommen")
    # zu kurz: Hinweis, Link bleibt offen
    status, _, page = b.request("POST", "/password", dict(form, password="Kurz1!", password2="Kurz1!"))
    if status != 400 or "zu kurz" not in page:
        fail(f"zu kurzes Passwort: {status}")
    # Richtlinie des AD (Komplexität: nur Kleinbuchstaben)
    weak = "nurkleinbuchstabenhier"
    status, _, page = b.request("POST", "/password", dict(form, password=weak, password2=weak))
    if status != 400 or "erfüllt die Regeln nicht" not in page:
        box = re.search(r'class="error"[^>]*>([^<]*)<', page)
        fail(f"Richtlinie des AD: {status} {box.group(1) if box else page[:200]}")
    status, headers, page = b.request("POST", "/password", form)
    if status != 303:
        fail(f"Passwort setzen: {status} {page[:400]}")
    if resume:
        # Abbruch nach dem Passwort: Link in neuem Browser direkt beim TOTP
        b = Browser()
        status, headers, _ = b.request("GET", path)
        if status != 303:
            fail(f"Link nach dem Passwort: {status}")
        status, _, page = b.request("GET", "/")
        if "schon festgelegt" not in page or "Neues Passwort" in page:
            fail(f"nach dem Passwort nicht direkt beim TOTP: {page[:300]}")
        csrf = field(page, "csrf")
    status, _, page = b.request("GET", "/")
    secret_text = re.search(r'<code class="secret">([A-Z2-7 ]+)</code>', page)
    if status != 200 or "<svg" not in page or not secret_text:
        fail(f"TOTP-Seite: {status} {page[:300]}")
    one_csp(b, "TOTP-Seite")
    for text in ("nicht im selben Passwortsafe", "Ente Auth", "Bitwarden Authenticator", "Aegis"):
        if text not in page:
            fail(f"TOTP-Seite ohne „{text}“")
    secret = secret_text.group(1).replace(" ", "")
    status, _, page = b.request("POST", "/totp", {"csrf": csrf, "code": "000000"})
    if status != 400 or "Der Code stimmt nicht" not in page:
        fail(f"falscher Code: {status}")
    status, _, page = b.request("POST", "/totp", {"csrf": csrf, "code": pyotp.TOTP(secret).now()})
    if status != 303:
        fail(f"Code: {status} {page[:300]}")
    status, headers, page = b.request("GET", "/")
    if status != 200 or "Fertig" not in page:
        fail(f"Fertig-Seite: {status} {page[:300]}")
    return password, secret, page


def remember(user, password, secret):
    data = load(IDSTATE)
    data.setdefault("users", {})[user] = password
    data[f"totp_{user}"] = secret
    data["totp_window"] = int(time.time() // 30)   # Code dieses Fensters ist verbraucht
    store(IDSTATE, data)


def step_redeem(user):
    """Aus extern: Link, Passwort (Fehler: zu kurz, Richtlinie), TOTP (falscher Code), Fertig-Seite."""
    password, secret, page = redeem(user)
    links = re.findall(r'<a href="(https://[^"]+)"', page)
    import yaml
    cfg = yaml.safe_load(Path("/var/lib/havora/havora.yaml").read_text())
    d = domain()
    # Links nach den aktiven Modulen (Abschnitt in der Antwortdatei)
    wanted = [f"https://{h}.{d}" for key, h in (("mail", "webmail"), ("cloud", "cloud"), ("chat", "chat"),
                                                 ("vault", "vault")) if key in cfg] + [f"https://sso.{d}"]
    if sorted(links) != sorted(wanted):
        fail(f"Links {links}, erwartet {wanted}")
    for expected in wanted:
        if expected not in links:
            fail(f"Link fehlt: {expected} ({links})")
    remember(user, password, secret)
    ok(f"{user}: Link aus extern ({SOURCE}) geöffnet, Token aus der Adresse (303 auf /), Cookie __Host- "
       "Secure HttpOnly SameSite=Strict, CSP ohne Skript; CSRF-Fehler, zu kurzes Passwort und Verstoß gegen die "
       "Richtlinie abgewiesen; Passwort gesetzt; QR + Schlüssel, falscher Code abgewiesen, TOTP bestätigt; "
       f"Fertig-Seite mit {len(links)} Links")


def step_after(user):
    """Auf dem Server: Status genutzt, Erstpasswort geändert, TOTP eigenes, Wechsel nicht ausstehend."""
    row = run("havora-identity", "user", "status", user).stdout.splitlines()[1].split()
    if row[1] != "-" or row[2] not in ("geändert", "-") or row[3] != "eigenes" or row[4] != "genutzt":
        fail(f"user status: {row}")
    ok(f"{user}: user status PASSWORTWECHSEL {row[1]}, ERSTPASSWORT {row[2]}, TOTP {row[3]}, EINLADUNG {row[4]}")


def step_login(user):
    """Anmeldung an Authelia mit neuem Passwort und TOTP aus der Willkommensseite."""
    s = ident().second_factor(user)
    if s.api("GET", "/api/state").get("authentication_level") != 2:
        fail("nicht Stufe 2")
    ok(f"{user}: Anmeldung an Authelia mit eigenem Passwort und neuem TOTP, Stufe 2")


def step_old_gone(user):
    """Erstpasswort und vorab erzeugter TOTP gelten nicht mehr."""
    ie = ident()
    initial = Path(f"/var/lib/havora/secrets/user_{user}").read_text().strip()
    s = ie.Session(f"sso.{domain()}")
    status, _, data = s.request("POST", "/api/firstfactor", {"username": user, "password": initial,
                                                             "keepMeLoggedIn": False})
    if status == 200 and b'"OK"' in data:
        fail("Erstpasswort gilt noch")
    old = load(STATE).get(f"old_totp_{user}")
    if old:
        s = ie.login(user)
        status, _, data = s.request("POST", "/api/secondfactor/totp", {"token": ie.fresh_totp(old)})
        if status == 200 and b'"OK"' in data:
            fail("vorab erzeugter TOTP gilt noch")
    ok(f"{user}: Erstpasswort abgewiesen" + (", vorab erzeugter TOTP vom Blatt abgewiesen (ersetzt)" if old else ""))


def step_again(user):
    """Link ein zweites Mal: dieselbe Fehlerseite wie für jeden ungültigen Link."""
    link = load(STATE)[user]
    b = Browser()
    status, _, page = b.request("GET", urllib.parse.urlsplit(link).path)
    status2, _, page2 = Browser().request("GET", "/i/" + secrets.token_urlsafe(32))
    if status != 404 or "funktioniert nicht" not in page:
        fail(f"zweites Öffnen: {status}")
    if (status2, page2) != (status, page):
        fail("Fehlerseite für unbekannten Link weicht ab")
    ok(f"{user}: Link ein zweites Mal abgewiesen (404, gleiche Seite wie ein unbekannter Link)")


def step_expire(user):
    """Abgelaufener Link (Ablauf in der Ablage zurückgesetzt): abgewiesen."""
    import hashlib
    token = load(STATE)[user].rsplit("/", 1)[1]
    path = STORE / f"{hashlib.sha256(token.encode()).hexdigest()}.json"
    record = json.loads(path.read_text())
    record["expires_at"] = "2026-01-01T00:00:00Z"
    st = path.stat()
    path.write_text(json.dumps(record))
    os.chown(path, st.st_uid, st.st_gid)
    status, _, page = Browser().request("GET", urllib.parse.urlsplit(load(STATE)[user]).path)
    if status != 404 or "funktioniert nicht" not in page:
        fail(f"abgelaufener Link: {status}")
    row = run("havora-identity", "user", "status", user).stdout.splitlines()[1].split()
    if row[4] != "abgelaufen":
        fail(f"user status: {row}")
    ok(f"{user}: abgelaufener Link abgewiesen (404), user status {row[4]}")


def step_admin_cli(user):
    """user invite für ein Admin-Konto: verweigert."""
    r = run("havora-identity", "user", "invite", user, check=False)
    if r.returncode != 1 or "Admin" not in r.stderr or link_of(r.stdout):
        fail(f"Admin: Exit {r.returncode} {r.stderr[:200]}")
    ok(f"{user} (Domain Admins): user invite verweigert, kein Link")


def step_admin_later(user):
    """Einladung angelegt, danach Admin geworden: Link abgewiesen (Prüfung beim Öffnen)."""
    step_create(user)
    run("samba-tool", "group", "addmembers", "Domain Admins", user)
    try:
        status, _, page = Browser().request("GET", urllib.parse.urlsplit(load(STATE)[user]).path)
        if status != 404 or "funktioniert nicht" not in page:
            fail(f"Admin-Link: {status}")
    finally:
        run("samba-tool", "group", "removemembers", "Domain Admins", user)
    log = run("journalctl", "-q", "-t", "havora-invite", "--since", "-2min", "-o", "cat").stdout
    if f"reason=admin user={user}" not in log:
        fail(f"Protokoll: {log[-300:]}")
    ok(f"{user}: nach der Einladung in Domain Admins: Link abgewiesen (Protokoll reason=admin), danach "
       "wieder entfernt")


def step_refuse_own(user):
    """Eigenes Passwort und TOTP: invite nur mit --force."""
    r = run("havora-identity", "user", "invite", user, check=False)
    if r.returncode != 1 or "--force" not in r.stderr:
        fail(f"Exit {r.returncode} {r.stderr[:200]}")
    r = run("havora-identity", "user", "invite", "--force", user, check=False)
    if r.returncode != 1 or "--yes" not in r.stderr:
        fail(f"--force ohne Terminal: Exit {r.returncode} {r.stderr[:200]}")
    ok(f"{user}: eigenes Passwort und TOTP: user invite verweigert, --force ohne --yes abgebrochen")


def step_revoke(user):
    step_create(user)
    run("havora-identity", "user", "invite", "--revoke", user)
    status, _, _ = Browser().request("GET", urllib.parse.urlsplit(load(STATE)[user]).path)
    row = run("havora-identity", "user", "status", user).stdout.splitlines()[1].split()
    if status != 404 or row[4] != "widerrufen":
        fail(f"widerrufen: {status} {row}")
    ok(f"{user}: widerrufener Link abgewiesen, Status {row[4]}")


def step_pdf(user):
    """user invite -o: PDF mit QR-Code = Link."""
    pdf = f"/dev/shm/e2e-invite-{user}.pdf"
    if os.path.exists(pdf):
        os.remove(pdf)
    run("havora-identity", "user", "invite", user, "-o", pdf)
    with tempfile.TemporaryDirectory(dir="/dev/shm") as d:
        run("pdftoppm", "-r", "200", "-png", pdf, f"{d}/s")
        uri = run("zbarimg", "--raw", "-q", *sorted(str(p) for p in Path(d).glob("s*.png"))).stdout.strip()
    text = " ".join(run("pdftotext", "-layout", pdf, "-").stdout.split())
    mode = oct(os.stat(pdf).st_mode & 0o777)
    os.remove(pdf)
    if not uri.startswith(f"https://start.{domain()}/i/") or mode != "0o600":
        fail(f"QR {uri[:40]} …, {mode}")
    for expected in ("Ihre Einladung", user, "Gültig bis", "Authenticator"):
        if expected not in text:
            fail(f"fehlt im PDF: {expected}")
    data = load(STATE)
    data[user] = uri
    store(STATE, data)
    ok(f"{user}: Einladung als PDF ({mode}), QR-Code = Link, Texte vorhanden")


def step_bruteforce(source="192.0.2.9", count=8):
    """Raten von Links aus einer eigenen Adresse: CrowdSec sperrt (havora/identity-invite-bf)."""
    if source not in run("ip", "-n", "extern", "-4", "addr").stdout:
        run("ip", "-n", "extern", "addr", "add", f"{source}/24", "dev", "hv-e2e-ns")
    rc = 0
    for _ in range(int(count)):
        r = run("ip", "netns", "exec", "extern", "env", f"E2E_SOURCE={source}", "python3", __file__, "probe",
                check=False)
        rc = r.returncode
    deadline = time.time() + 90
    decisions = ""
    while time.time() < deadline:
        decisions = run("cscli", "decisions", "list", "-i", source, "-o", "json", check=False).stdout
        if "havora/identity-invite-bf" in decisions:
            break
        time.sleep(3)
    else:
        alerts = run("cscli", "alerts", "list", "-o", "raw", check=False).stdout
        fail(f"keine Decision für {source}: {decisions[:200]} {alerts[-400:]}")
    # Sperre wirkt (Bouncer nftables bzw. Caddy)
    deadline = time.time() + 60
    blocked = False
    while time.time() < deadline and not blocked:
        r = run("ip", "netns", "exec", "extern", "env", f"E2E_SOURCE={source}", "python3", __file__, "probe",
                check=False)
        blocked = "GESPERRT" in r.stdout
        time.sleep(2)
    if not blocked:
        fail("Adresse nach der Decision nicht gesperrt")
    other = run("ip", "netns", "exec", "extern", "env", "E2E_SOURCE=192.0.2.8", "python3", __file__, "probe",
                check=False).stdout
    run("cscli", "decisions", "delete", "-i", source, check=False)
    if "404" not in other:
        fail(f"andere Adresse betroffen: {other}")
    ok(f"{count} geratene Links von {source}: Decision havora/identity-invite-bf, Adresse gesperrt, "
       "192.0.2.8 weiter erreichbar; Decision gelöscht")
    del rc


def step_probe():
    """Ein geratener Link (im Namespace extern aufgerufen)."""
    try:
        status, _, _ = Browser().request("GET", "/i/" + secrets.token_urlsafe(32))
        print(status)
    except (OSError, ssl.SSLError) as e:
        print(f"GESPERRT {type(e).__name__}")
        return
    if status == 403:
        print("GESPERRT 403")


def step_ratelimit(source="192.0.2.10", count=80):
    """Rate-Limit von havora-proxy: zu viele Anfragen an start.<domain> von einer Adresse bekommen 429."""
    if source not in run("ip", "-n", "extern", "-4", "addr").stdout:
        run("ip", "-n", "extern", "addr", "add", f"{source}/24", "dev", "hv-e2e-ns")
    r = run("ip", "netns", "exec", "extern", "env", f"E2E_SOURCE={source}", "python3", __file__, "burst", str(count))
    codes = json.loads(r.stdout.strip().splitlines()[-1])
    other = run("ip", "netns", "exec", "extern", "env", "E2E_SOURCE=192.0.2.8", "python3", __file__, "burst", "1")
    if codes.get("429", 0) == 0 or codes.get("200", 0) == 0 or json.loads(other.stdout.splitlines()[-1]) != {"200": 1}:
        fail(f"Rate-Limit: {codes}, andere Adresse {other.stdout.strip()}")
    ok(f"{count} Anfragen von {source} an /static/invite.css: {codes} (Caddy rate_limit), 192.0.2.8 weiter 200")


def step_burst(count):
    codes = {}
    for _ in range(int(count)):
        # Ab 0.32.0 gehört / ohne Sitzung der Startseite von havora-proxy;
        # die Stile gehen wie der Link an den Dienst (Rate-Limit invite)
        status, _, _ = Browser().request("GET", "/static/invite.css")
        codes[str(status)] = codes.get(str(status), 0) + 1
    print(json.dumps(codes))


def step_journal():
    """Keine Token, Passwörter oder TOTP-Schlüssel im Journal (auch nicht im Zugriffsprotokoll von Caddy)."""
    data = load(STATE)
    ids = load(IDSTATE)
    tokens = [v.rsplit("/", 1)[1] for k, v in data.items() if isinstance(v, str) and "/i/" in v]
    values = tokens + [v for k, v in ids.items() if k.startswith("totp_") and isinstance(v, str)]
    values += [v for k, v in (ids.get("users") or {}).items() if k in data]
    journal = run("journalctl", "-q", "-b", "-o", "cat").stdout
    for value in values:
        if value in journal:
            fail("Token, Passwort oder Schlüssel im Journal")
    logged = [line for line in journal.splitlines() if '"uri"' in line and "start." in line
              and "/i/" in line.replace("/i/REDACTED", "")]
    if logged:
        # Ausgabe ohne Token: Pfad nach /i/ gekürzt
        fail(f"Pfad /i/ im Zugriffsprotokoll von Caddy ({len(logged)} Zeilen), z. B. "
             + re.sub(r"/i/[A-Za-z0-9_-]+", "/i/…", logged[0])[:600])
    log = run("journalctl", "-q", "-b", "-t", "havora-invite", "-o", "cat").stdout
    events = sorted({m.group(1) for m in re.finditer(r"event=(\w+)", log)})
    ok(f"{len(values)} Geheimnisse nicht im Journal ({len(journal.splitlines())} Zeilen), kein /i/ im "
       f"Zugriffsprotokoll; Ereignisse havora-invite: {', '.join(events)}")


def step_must_change(user):
    """Ausstehender Passwortwechsel entfällt durch das Passwort der Willkommensseite."""
    row = run("havora-identity", "user", "status", user).stdout.splitlines()[1].split()
    if row[1] != "ausstehend":
        fail(f"vorher nicht ausstehend: {row}")
    step_create(user)
    password, secret, _ = redeem(user, resume=True)
    remember(user, password, secret)
    row = run("havora-identity", "user", "status", user).stdout.splitlines()[1].split()
    if row[1] != "-":
        fail(f"Wechsel noch ausstehend: {row}")
    # Anmeldung an Authelia (127.0.0.1:9091) nicht hier: Der Schritt läuft im
    # Namespace extern, dort ist 127.0.0.1 nicht der Server (eigener Schritt login)
    ok(f"{user}: Passwortwechsel war ausstehend, nach der Einladung nicht mehr; nach dem Passwort abgebrochen, "
       "Link erneut: direkt beim TOTP (Passwort nicht erneut setzbar), dann verbraucht")


def step_log_redact(source="192.0.2.11"):
    """Token geratener Links nie im Protokoll von Caddy, auch wenn die Anfrage die Route mit
    log_skip nicht erreicht: Port 80 (Umleitung, Token auch im Location-Header). Bouncer 403
    und Rate-Limit 429 prüft havora-proxy (tests/test_caddy.py); hier sperrt CrowdSec
    (identity-invite-bf) die Quelle vorher schon per nftables."""
    if source not in run("ip", "-n", "extern", "-4", "addr").stdout:
        run("ip", "-n", "extern", "addr", "add", f"{source}/24", "dev", "hv-e2e-ns")
    token = secrets.token_urlsafe(32)
    r80 = run("ip", "netns", "exec", "extern", "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
              "--interface", source, "--max-time", "10", "--resolve", f"{host()}:80:{CONNECT}",
              f"http://{host()}/i/{token}").stdout.strip()
    if r80 != "308":
        fail(f"Port 80: {r80} (erwartet 308)")
    time.sleep(3)
    journal = run("journalctl", "-q", "-b", "--since", "-10min", "-o", "cat").stdout
    if token in journal:
        fail("Token im Journal (Anfrage über Port 80)")
    if "/i/REDACTED" not in journal:
        fail("Anfrage an /i/ fehlt im Zugriffsprotokoll (erwartet /i/REDACTED)")
    ok(f"Token nicht im Protokoll: Port 80 ({r80}), Pfad und Location als /i/REDACTED")


def main():
    steps = {name[5:].replace("_", "-"): fn for name, fn in globals().items() if name.startswith("step_")}
    steps[sys.argv[1]](*sys.argv[2:])


if __name__ == "__main__":
    main()
