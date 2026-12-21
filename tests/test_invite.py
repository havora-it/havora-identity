"""Einladungslinks: Ablage (invite_store), Willkommensseite (invite_server), havora-identity user invite."""
import datetime
import http.client
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import sqlite3
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
INVITE = ROOT / "module" / "invite"
LIB = ROOT / "module" / "lib"
sys.path.insert(0, str(INVITE))
sys.path.insert(0, str(LIB))
import invite_helper as hlp  # noqa: E402
import invite_server as srv  # noqa: E402
import invite_store as store_mod  # noqa: E402

UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 11, 1, 12, 0, tzinfo=UTC)
DOMAIN_SID = "S-1-5-21-1-2-3"
USERS_SID = f"{DOMAIN_SID}-513"


def load_tool():
    loader = importlib.machinery.SourceFileLoader("havora_identity_invite", str(ROOT / "sbin" / "havora-identity"))
    spec = importlib.util.spec_from_loader("havora_identity_invite", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


tool = load_tool()
tool.LIB = str(LIB)
tool.INVITE = str(INVITE)


# --- Ablage --------------------------------------------------------------------

@pytest.fixture
def store(tmp_path):
    root = tmp_path / "invite"
    root.mkdir()
    return store_mod.Store(root)


def test_parse_valid():
    assert store_mod.parse_valid("7d") == 7 * 86400
    assert store_mod.parse_valid("48h") == 48 * 3600
    assert store_mod.parse_valid("90m") == 5400
    for bad in ("0d", "31d", "30m", "7", "7w", "", None, "-1d"):
        with pytest.raises(store_mod.InviteError):
            store_mod.parse_valid(bad)


def test_token_only_hashed(store):
    token, record = store.create("anna", "20261101100000.0Z", 7 * 86400, now=NOW)
    assert store_mod.valid_format(token) and len(token) == 43
    files = list(store.dir.iterdir())
    assert [f.name for f in files] == [store_mod.token_hash(token) + ".json"]
    assert oct(files[0].stat().st_mode & 0o777) == "0o600" and oct(store.dir.stat().st_mode & 0o777) == "0o700"
    assert token not in files[0].read_text()
    assert record["expires_at"] == "2026-11-08T12:00:00Z" and record["used_at"] is None
    digest, found = store.check(token, now=NOW)
    assert digest == store_mod.token_hash(token) and found["user"] == "anna"


def test_check_rejects(store):
    token, _ = store.create("anna", "w", 3600, now=NOW)
    assert store.check("kurz", now=NOW) == (None, "format")
    assert store.check("A" * 43, now=NOW) == (None, "unbekannt")
    assert store.check(token + "x", now=NOW) == (None, "format")
    assert store.check("../../etc/passwd" + "a" * 27, now=NOW)[0] is None
    # Ablauf
    assert store.check(token, now=NOW + datetime.timedelta(minutes=59))[0] is not None
    assert store.check(token, now=NOW + datetime.timedelta(hours=1)) == (None, store_mod.EXPIRED)


def test_single_use(store):
    token, _ = store.create("anna", "w", 3600, now=NOW)
    digest, _ = store.check(token, now=NOW)
    assert store.consume(digest, now=NOW) is not None
    assert store.check(token, now=NOW) == (None, store_mod.USED)
    assert store.consume(digest, now=NOW) is None


def test_consume_failure_keeps_link_open(store):
    token, _ = store.create("anna", "w", 3600, now=NOW)
    digest, _ = store.check(token, now=NOW)

    def boom(record):
        raise srv.PolicyError("zu kurz")
    with pytest.raises(srv.PolicyError):
        store.consume(digest, now=NOW, before=boom)
    assert store.check(token, now=NOW)[0] == digest
    called = []
    assert store.consume(digest, now=NOW, before=called.append)["used_at"]
    assert called and called[0]["user"] == "anna"


def test_new_invite_revokes_old_and_revoke(store):
    old, _ = store.create("anna", "w", 3600, now=NOW)
    other, _ = store.create("ben", "w", 3600, now=NOW)
    new, _ = store.create("Anna", "w", 3600, now=NOW + datetime.timedelta(seconds=1))
    assert store.check(old, now=NOW) == (None, store_mod.REVOKED)
    assert store.check(new, now=NOW)[0] and store.check(other, now=NOW)[0]
    assert store.revoke("anna", now=NOW) == 1 and store.revoke("anna", now=NOW) == 0
    assert store.check(new, now=NOW) == (None, store_mod.REVOKED)
    assert store.latest()["anna"]["revoked_at"]


def test_cleanup(store):
    used, _ = store.create("anna", "w", 3600, now=NOW)
    store.consume(store_mod.token_hash(used), now=NOW)
    store.create("ben", "w", 3600, now=NOW)       # bleibt offen
    # used_at setzt mark() mit der echten Uhrzeit (nach dem Passwort-Setzen),
    # daher ab der echten Zeit rechnen, sonst scheitert der Test ab NOW + 10 Tagen
    later = max(NOW, datetime.datetime.now(UTC)) + datetime.timedelta(days=40)
    assert store.cleanup(now=NOW) == 0
    # ben ist inzwischen abgelaufen (seit 40 Tagen), anna benutzt: beide weg
    assert store.cleanup(now=later) == 2 and store.records() == []


def test_store_missing_root(tmp_path):
    with pytest.raises(store_mod.InviteError):
        store_mod.Store(tmp_path / "fehlt").create("anna", "w", 3600)



# --- Ablage: Symlinks und Rechte (havora.safefs bzw. Ersatz im Container) -------

def fs_variants():
    core = os.environ.get("HAVORA_CORE_LIB")
    if core and core not in sys.path:
        sys.path.insert(1, core)
    variants = [pytest.param(store_mod._LocalFs, id="container")]
    try:
        from havora import safefs
        variants.append(pytest.param(safefs, id="safefs"))
    except ImportError:
        pass
    return variants


@pytest.fixture(params=fs_variants())
def fs_store(request, tmp_path):
    root = tmp_path / "invite"
    root.mkdir(mode=0o700)
    return store_mod.Store(root, fs=request.param)


def test_default_fs_prefers_safefs():
    fs = store_mod.default_fs()
    assert fs is store_mod._LocalFs or fs.__name__ == "havora.safefs"


def test_store_modes(fs_store):
    token, _ = fs_store.create("anna", "w", 3600, now=NOW)
    path = fs_store._path(store_mod.token_hash(token))
    assert oct(fs_store.dir.stat().st_mode & 0o777) == "0o700"
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    assert oct((fs_store.root / ".lock").stat().st_mode & 0o777) == "0o600"
    # keine Reste temporärer Dateien
    assert [p.name for p in fs_store.dir.iterdir()] == [path.name]
    assert fs_store.check(token, now=NOW)[0] == store_mod.token_hash(token)


def test_store_invites_symlink_not_followed(fs_store, tmp_path):
    target = tmp_path / "ziel"
    target.mkdir()
    fs_store.dir.symlink_to(target)
    with pytest.raises((OSError, store_mod.InviteError)):
        fs_store.create("anna", "w", 3600, now=NOW)
    assert list(target.iterdir()) == []


def test_store_lock_symlink_not_followed(fs_store, tmp_path):
    target = tmp_path / "opfer"
    target.write_text("bleibt")
    (fs_store.root / ".lock").symlink_to(target)
    with pytest.raises((OSError, store_mod.InviteError)):
        fs_store.create("anna", "w", 3600, now=NOW)
    assert target.read_text() == "bleibt"


def test_store_record_symlink_replaced_not_followed(fs_store, tmp_path):
    token, _ = fs_store.create("anna", "w", 3600, now=NOW)
    digest = store_mod.token_hash(token)
    path = fs_store._path(digest)
    target = tmp_path / "opfer.json"
    target.write_text(path.read_text())
    path.unlink()
    path.symlink_to(target)
    before = target.read_text()
    # Lesen folgt dem Symlink nicht (havora.safefs nur in Verzeichnissen, die
    # dem Aufrufer gehören und nicht für andere beschreibbar sind – wie hier)
    if fs_store.fs is store_mod._LocalFs:
        assert fs_store.load(digest) is None
        assert fs_store.check(token, now=NOW) == (None, "unbekannt")
    # Schreiben ersetzt den Symlink, statt das Ziel zu überschreiben
    fs_store._write(digest, {"user": "anna", "expires_at": "2026-11-02T12:00:00Z", "created_at": "x"})
    assert not path.is_symlink() and target.read_text() == before


def test_store_root_symlink_rejected_with_safefs(tmp_path):
    variants = [v.values[0] for v in fs_variants() if v.id == "safefs"]
    if not variants:
        pytest.skip("havora.safefs nicht verfügbar (HAVORA_CORE_LIB)")
    real = tmp_path / "echt"
    real.mkdir(mode=0o700)
    os.chmod(tmp_path, 0o777)  # Verzeichnis für andere beschreibbar: Symlink darin nicht vertrauenswürdig
    try:
        (tmp_path / "invite").symlink_to(real)
        with pytest.raises(store_mod.InviteError):
            store_mod.Store(tmp_path / "invite", fs=variants[0]).create("anna", "w", 3600, now=NOW)
        assert list(real.iterdir()) == []
    finally:
        os.chmod(tmp_path, 0o700)

# --- Willkommensseite ----------------------------------------------------------

def account(name, rid=1105, groups=(), uac=512, sids=(), when="20261101100000.0Z"):
    return {"dn": f"CN={name},CN=Users,DC=ad,DC=muster,DC=de", "sam": name, "when_created": when,
            "display_name": name.title(), "mail": f"{name}@muster.de", "uac": uac, "sid": f"{DOMAIN_SID}-{rid}",
            "sids": {USERS_SID, *sids}, "groups": [g.lower() for g in groups]}


def test_excluded():
    assert hlp.excluded(account("anna")) is None
    assert hlp.excluded(None) == "kein-konto"
    assert hlp.excluded(account("anna", uac=514)) == "deaktiviert"
    assert hlp.excluded(account("chef", sids={f"{DOMAIN_SID}-512"})) == "admin"       # Domain Admins (auch verschachtelt)
    assert hlp.excluded(account("op", sids={"S-1-5-32-548"})) == "admin"              # Account Operators
    assert hlp.excluded(account("x", rid=500)) == "admin"                             # Administrator
    assert hlp.excluded(account("havora-ldap-mail")) == "dienstkonto"
    assert hlp.excluded(account("svc", groups=["havora-service-accounts"])) == "dienstkonto"
    # gleiche RID in einer fremden Domäne zählt nicht
    assert hlp.excluded(account("anna", sids={"S-1-5-21-9-9-9-512"})) is None


def test_totp_verify_and_uri():
    secret = srv.new_secret()
    assert len(secret) == 52
    now = 1_800_000_000
    code = srv.hotp(secret, now // 30)
    assert srv.verify(secret, code, now=now) and srv.verify(secret, f"{code[:3]} {code[3:]}", now=now)
    assert srv.verify(secret, srv.hotp(secret, now // 30 - 1), now=now)
    assert not srv.verify(secret, srv.hotp(secret, now // 30 - 3), now=now)
    assert not srv.verify(secret, "12345", now=now) and not srv.verify(secret, "", now=now)
    # RFC 6238, Anhang B (SHA1, 8 Stellen)
    rfc = __import__("base64").b32encode(b"12345678901234567890").decode()
    assert srv.hotp(rfc, 59 // 30, 8) == "94287082"
    uri = srv.otpauth(secret, srv.app_issuer("Müller & Söhne GmbH"), "anna")
    assert uri.startswith("otpauth://totp/M%C3%BCller%20und%20S%C3%B6hne%20GmbH:anna?secret=")


class FakeDirectory:
    def __init__(self, **accounts):
        self.accounts = accounts
        self.passwords = {}
        self.down = False
        self.policy = 12

    def account(self, user):
        if self.down:
            raise srv.Unavailable("aus")
        return self.accounts.get(user)

    def min_length(self):
        return self.policy

    def set_password(self, dn, password):
        if "anna" in password.lower() or len(password) < self.policy:
            raise srv.PolicyError("check_password_restrictions")
        self.passwords[dn] = password


class FakeAuthelia:
    def __init__(self):
        self.stored = {}

    def store(self, user, secret):
        self.stored[user] = secret
        return "2026-11-01 12:00:00"


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setattr(srv, "FLOOR", 0)
    root = tmp_path / "invite"
    root.mkdir()
    st = store_mod.Store(root)
    directory = FakeDirectory(anna=account("anna"), chef=account("chef", sids={f"{DOMAIN_SID}-512"}))
    cfg = {"start_url": "https://start.muster.de", "customer": "Muster & Söhne", "locale": "de_DE",
           "links": [{"key": "webmail", "url": "https://webmail.muster.de"},
                     {"key": "sso", "url": "https://sso.muster.de"}],
           "authelia": {"digits": 6, "period": 30}}
    helper = hlp.Helper(cfg, store=st, directory=directory, authelia=FakeAuthelia())
    app = srv.App(cfg, helper=helper.handle)
    app.store, app.directory, app.authelia, app.helper_obj = st, directory, helper.authelia, helper
    return app


def test_flow(app, capsys):
    token, _ = app.store.create("anna", "20261101100000.0Z", 3600)
    status, _, sid = app.open_link(token, "192.0.2.7")
    assert status == 303 and sid
    session = app.sessions.get(sid)
    assert session["stage"] == "password" and session["user"] == "anna"
    page = app.password_page(session)
    assert "Hallo Anna" in page and 'autocomplete="new-password"' in page and session["csrf"] in page
    # Prüfungen vor dem AD
    assert app.submit_password(session, {"password": "a", "password2": "b"}, "ip")[0] == 400
    assert app.submit_password(session, {"password": "kurz", "password2": "kurz"}, "ip")[0] == 400
    # Richtlinie des AD: Link bleibt offen
    status, page = app.submit_password(session, {"password": "Anna-ist-toll-1", "password2": "Anna-ist-toll-1"}, "ip")
    assert status == 400 and "erfüllt die Regeln nicht" in page
    assert app.store.check(token)[0]
    assert app.submit_password(session, {"password": "Gutes Passwort 42!", "password2": "Gutes Passwort 42!"},
                               "ip") == (303, "")
    assert app.directory.passwords == {account("anna")["dn"]: "Gutes Passwort 42!"}
    digest, record = app.store.check(token)
    assert digest and record["password_set_at"] and not record["used_at"]
    assert session["stage"] == "totp" and session["totp_secret"]
    # Link erneut (andere Sitzung): direkt zum TOTP, Passwort nicht erneut setzbar
    status, _, sid_again = app.open_link(token, "192.0.2.8")
    again = app.sessions.get(sid_again)
    assert status == 303 and again["stage"] == "totp" and again["resumed"]
    assert "schon festgelegt" in app.totp_page(again)
    assert app.helper_obj.handle({"op": "password", "token": token, "password": "Anderes Passwort 1!"})[
        "reason"] == "passwort-schon-gesetzt"
    assert app.directory.passwords[account("anna")["dn"]] == "Gutes Passwort 42!"
    page = app.totp_page(session)
    assert "<svg" in page and "Ihr Passwort ist festgelegt" in page and "Passwortsafe" in page
    assert "Ente Auth" in page and "Bitwarden Authenticator" in page
    # falscher Code, dann richtiger
    assert app.submit_totp(session, {"code": "000000"}, "ip")[0] == 400
    secret = session["totp_secret"]
    assert app.submit_totp(session, {"code": srv.hotp(secret, int(time.time() // 30))}, "ip") == (303, "")
    assert app.authelia.stored == {"anna": secret} and session["stage"] == "done"
    assert app.store.check(token) == (None, store_mod.USED)
    done = app.done_page()
    assert "https://webmail.muster.de" in done and "verbraucht" in done
    # Seite „Zertifikat einrichten“ (havora-pki) nur, wenn invite.json sie nennt
    assert "Zertifikat einrichten" not in done
    app.cfg["cert_url"] = "https://start.muster.de/zertifikat/"
    assert ('<a href="https://start.muster.de/zertifikat/" target="_blank" rel="noopener noreferrer">'
            'Zertifikat einrichten<span class="visually-hidden"> (öffnet in neuem Tab)</span></a>') in app.done_page()
    # Grundregel 2026-12-19/21: jeder Link auf einen anderen Host in neuem Tab mit Hinweis
    assert_links_new_tab(app.done_page(), "(öffnet in neuem Tab)")
    # Link ein zweites Mal
    status, page, sid2 = app.open_link(token, "192.0.2.7")
    assert status == 404 and sid2 is None and "funktioniert nicht" in page
    log = capsys.readouterr().out
    assert token not in log and "Gutes Passwort" not in log and secret not in log
    assert "event=password_set ip=ip user=anna" in log and "event=totp_set" in log
    assert "event=link_invalid ip=192.0.2.7 reason=genutzt user=anna" in log
    assert "event=link_opened ip=192.0.2.8 user=anna stage=totp" in log


def test_same_error_for_all_invalid_links(app, capsys):
    expired, _ = app.store.create("anna", "20261101100000.0Z", 3600, now=NOW - datetime.timedelta(days=1))
    admin, _ = app.store.create("chef", "20261101100000.0Z", 3600)
    gone, _ = app.store.create("weg", "20261101100000.0Z", 3600)
    pages = set()
    for token in (expired, admin, gone, "A" * 43, "x"):
        status, page, sid = app.open_link(token, "192.0.2.9")
        assert status == 404 and sid is None
        pages.add(page)
    assert len(pages) == 1
    log = capsys.readouterr().out
    assert "reason=admin" in log and "reason=abgelaufen" in log and "reason=kein-konto" in log
    assert "reason=format" in log and "reason=unbekannt" in log


def test_reused_name_other_account(app):
    token, _ = app.store.create("anna", "20250101000000.0Z", 3600)
    assert app.open_link(token, "ip")[0] == 404


def test_admin_since_invite(app):
    """Wird das Konto nach dem Öffnen Admin, scheitert das Setzen (Prüfung unter der Sperre)."""
    token, _ = app.store.create("anna", "20261101100000.0Z", 3600)
    _, _, sid = app.open_link(token, "ip")
    app.directory.accounts["anna"] = account("anna", sids={f"{DOMAIN_SID}-512"})
    status, _ = app.submit_password(app.sessions.get(sid), {"password": "Gutes Passwort 42!",
                                                            "password2": "Gutes Passwort 42!"}, "ip")
    assert status == 404 and app.directory.passwords == {}
    assert app.store.check(token)[0]


def test_rate_limit(app):
    for _ in range(srv.FAIL_PER_IP):
        assert app.open_link("A" * 43, "192.0.2.66")[0] == 404
    token, _ = app.store.create("anna", "20261101100000.0Z", 3600)
    assert app.open_link(token, "192.0.2.66")[0] == 429
    assert app.open_link(token, "192.0.2.67")[0] == 303


def test_dc_down(app):
    token, _ = app.store.create("anna", "20261101100000.0Z", 3600)
    app.directory.down = True
    assert app.open_link(token, "ip")[0] == 503
    app.directory.down = False
    assert app.open_link(token, "ip")[0] == 303


def test_constant_time_floor(app, monkeypatch):
    monkeypatch.setattr(srv, "FLOOR", 0.2)
    start = time.monotonic()
    app.open_link("A" * 43, "ip")
    assert time.monotonic() - start >= 0.2


# --- HTTP ----------------------------------------------------------------------

@pytest.fixture
def http_app(app):
    srv.Handler.app = app
    server = srv.Server(("127.0.0.1", 0), srv.Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield app, server.server_address[1]
    server.shutdown()


def request(port, method, path, body=None, cookie=None, origin="https://start.muster.de"):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {"X-Forwarded-For": "192.0.2.7"}
    if cookie:
        headers["Cookie"] = cookie
    if body is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        if origin:
            headers["Origin"] = origin
        body = "&".join(f"{k}={__import__('urllib.parse').parse.quote(v)}" for k, v in body.items())
    conn.request(method, path, body=body, headers=headers)
    response = conn.getresponse()
    return response.status, {k.lower(): v for k, v in response.getheaders()}, response.read().decode()


def test_http(http_app):
    app, port = http_app
    token, _ = app.store.create("anna", "20261101100000.0Z", 3600)
    status, headers, _ = request(port, "GET", f"/i/{token}")
    assert status == 303 and headers["location"] == "/"
    cookie = headers["set-cookie"]
    assert cookie.startswith("__Host-havora_invite=") and "Secure" in cookie and "HttpOnly" in cookie
    assert "SameSite=Strict" in cookie
    assert "script-src" not in headers["content-security-policy"]
    assert "default-src 'none'" in headers["content-security-policy"]
    assert headers["referrer-policy"] == "no-referrer" and headers["cache-control"] == "no-store"
    assert '<meta name="referrer" content="same-origin">' in app.invalid()
    jar = cookie.split(";", 1)[0]
    status, headers, page = request(port, "GET", "/", cookie=jar)
    assert status == 200 and "Neues Passwort" in page
    # Formularseiten: same-origin, sonst schickt Chrome beim POST Origin: null
    assert headers["referrer-policy"] == "same-origin"
    csrf = page.split('name="csrf" value="', 1)[1].split('"', 1)[0]
    form = {"csrf": csrf, "password": "Gutes Passwort 42!", "password2": "Gutes Passwort 42!"}
    # ohne CSRF-Token, mit fremdem Origin, ohne Sitzung: abgewiesen, Link bleibt offen
    assert request(port, "POST", "/password", dict(form, csrf="falsch"), cookie=jar)[0] == 400
    assert request(port, "POST", "/password", form, cookie=jar, origin="https://evil.example")[0] == 400
    assert request(port, "POST", "/password", form)[0] == 400
    assert app.store.check(token)[0]
    status, headers, _ = request(port, "POST", "/password", form, cookie=jar)
    assert status == 303
    status, _, page = request(port, "GET", "/", cookie=jar)
    assert "<svg" in page and "Code aus der App" in page
    session = app.sessions.get(jar.split("=", 1)[1])
    code = srv.hotp(session["totp_secret"], int(time.time() // 30))
    assert request(port, "POST", "/totp", {"csrf": csrf, "code": code}, cookie=jar)[0] == 303
    status, headers, page = request(port, "GET", "/", cookie=jar)
    assert "Fertig" in page and "Max-Age=0" in headers["set-cookie"]
    # Sitzung ist weg
    assert "Einladungslink" in request(port, "GET", "/", cookie=jar)[2]
    # Statisches und Gesundheit
    assert request(port, "GET", "/static/invite.css")[0] == 200
    assert request(port, "GET", "/health")[2] == "ok"
    assert request(port, "GET", "/etc/passwd")[0] == 404


def test_unix_socket(app, tmp_path, monkeypatch):
    """listen: unix:<pfad> (ab 0.40.0): Socket 0666 (Zugriff regelt das Verzeichnis), alter Socket wird
    ersetzt, X-Forwarded-For von Caddy zählt als Adresse, Healthcheck über den Socket."""
    import socket
    import subprocess
    path = tmp_path / "invite.sock"
    stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stale.bind(str(path))
    stale.close()  # alter Socket ohne Prozess (nach podman kill)
    srv.Handler.app = app
    server = srv.make_server(f"unix:{path}", srv.Handler)
    assert isinstance(server, srv.UnixServer) and path.is_socket() and (path.stat().st_mode & 0o777) == 0o666
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    seen = []
    monkeypatch.setattr(srv.Handler, "client_ip", lambda self, orig=srv.Handler.client_ip: seen.append(orig(self))
                        or seen[-1])
    try:
        for xff, expect in (("192.0.2.7", "192.0.2.7"), (None, "-")):
            conn = http.client.HTTPConnection("localhost", timeout=10)
            conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            conn.sock.connect(str(path))
            conn.request("GET", "/i/unbekannt", headers={"X-Forwarded-For": xff} if xff else {})
            assert conn.getresponse().status in (200, 400, 404, 410)
            conn.close()
            assert seen[-1] == expect
        cfg = tmp_path / "config.json"
        cfg.write_text(json.dumps({"listen": f"unix:{path}"}))
        env = dict(os.environ, HAVORA_INVITE_CONFIG=str(cfg))
        assert subprocess.run([sys.executable, str(INVITE / "health.py")], env=env, timeout=20).returncode == 0
        cfg.write_text(json.dumps({"listen": f"unix:{tmp_path / 'fehlt.sock'}"}))
        assert subprocess.run([sys.executable, str(INVITE / "health.py")], env=env, timeout=20).returncode == 1
    finally:
        server.shutdown()
        server.server_close()
    # TCP wie bis 0.39 bleibt möglich (Tests, Übergang)
    tcp = srv.make_server("127.0.0.1:0", srv.Handler)
    assert isinstance(tcp, srv.Server)
    tcp.server_close()


def test_page_texts_english(app):
    app.t = srv.invite_texts.texts("en_GB")
    assert "does not work" in app.invalid()
    app.branding = True
    assert "logo-dunkel.svg" in app.invalid() and 'lang="en"' in app.invalid()


def test_qr_svg():
    pytest.importorskip("qrcode")
    svg = srv.qr_svg("otpauth://totp/x:y?secret=AB")
    assert svg.startswith('<svg class="qr"') and 'fill="#0b1a2e"' in svg and "style=" not in svg


def test_authelia_import(tmp_path, monkeypatch):
    """Import über das Programm authelia (Attrappe): YAML mit Base64 des Schlüssels, Datei danach weg."""
    monkeypatch.setattr(hlp, "RUN", tmp_path / "run")
    db = tmp_path / "db.sqlite3"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE totp_configurations (username TEXT, created_at TEXT)")
    con.commit()
    con.close()
    seen = {}

    def fake(cmd, **kw):
        seen["cmd"] = cmd
        seen["yaml"] = Path(cmd[5]).read_text()
        seen["mode"] = oct(Path(cmd[5]).stat().st_mode & 0o777)
        c = sqlite3.connect(db)
        c.execute("INSERT INTO totp_configurations VALUES ('anna', '2026-11-01')")
        c.commit()
        c.close()
        return hlp.subprocess.CompletedProcess(cmd, 0, "Successfully imported 1", "")
    monkeypatch.setattr(hlp.subprocess, "run", fake)
    a = hlp.Authelia({"authelia": {"db": str(db), "encryption_key": "k" * 64, "issuer": "sso.muster.de",
                                   "digits": 6, "period": 30}})
    assert oct(a.conf.stat().st_mode & 0o777) == "0o600" and "k" * 64 in a.conf.read_text()
    assert a.store("anna", "ABCDEF") == "2026-11-01"
    assert seen["cmd"][1:5] == ["storage", "user", "totp", "import"] and seen["mode"] == "0o600"
    assert "secret: QUJDREVG" in seen["yaml"] and 'username: "anna"' in seen["yaml"]
    assert list((tmp_path / "run").glob("totp-*")) == []


def test_helper_checks_itself(app):
    """Der Helfer prüft Token, Schritt und Code selbst, unabhängig von der öffentlichen Seite."""
    h = app.helper_obj
    token, _ = app.store.create("anna", "20261101100000.0Z", 3600)
    assert h.handle({"op": "ping"}) == {"ok": True}
    assert h.handle({"op": "totp", "token": token, "secret": srv.new_secret(), "code": "1"})["reason"] == \
        "passwort-fehlt"
    assert h.handle({"op": "open", "token": "A" * 43})["error"] == "invalid"
    assert h.handle({"op": "password", "token": token, "password": "Gutes Passwort 42!"})["ok"]
    secret = srv.new_secret()
    assert h.handle({"op": "totp", "token": token, "secret": secret, "code": "000000"})["error"] == "code"
    assert h.handle({"op": "totp", "token": token, "secret": "KURZ", "code": srv.hotp("KURZ", 1)})["error"] == "code"
    code = srv.hotp(secret, int(time.time() // 30))
    assert h.handle({"op": "totp", "token": token, "secret": secret, "code": code})["ok"]
    assert h.handle({"op": "open", "token": token})["reason"] == store_mod.USED
    chef, _ = app.store.create("chef", "20261101100000.0Z", 3600)
    assert h.handle({"op": "password", "token": chef, "password": "Gutes Passwort 42!"})["reason"] == "admin"


def test_helper_socket(app, tmp_path):
    """Unix-Socket: eine JSON-Zeile hin und zurück; kaputte Anfragen ohne Absturz."""
    import socket as so
    path = tmp_path / "helper.sock"
    hlp.Handler.helper = app.helper_obj
    server = hlp.Server(str(path), hlp.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        assert hlp.call({"op": "ping"}, path=path) == {"ok": True}
        with so.socket(so.AF_UNIX, so.SOCK_STREAM) as s:
            s.connect(str(path))
            s.sendall(b"kaputt\n")
            assert json.loads(s.recv(4096))["error"] == "failed"
    finally:
        server.shutdown()


# --- havora-identity user invite -------------------------------------------------

class DC:
    def __init__(self, **accounts):
        self.accounts = accounts

    def __call__(self, cmd, **kw):
        names = [n for n in self.accounts if f"sAMAccountName={n})" in cmd[4]] \
            if "sAMAccountName=" in cmd[4] else list(self.accounts)
        out = ""
        for n in names:
            a = self.accounts[n]
            out += (f"dn: CN={n},CN=Users,DC=ad,DC=muster,DC=de\nsAMAccountName: {n}\n"
                    f"pwdLastSet: {a.get('pwdLastSet', '100')}\nuserAccountControl: {a.get('uac', 512)}\n"
                    f"whenCreated: 20261101100000.0Z\ndisplayName: {n.title()}\nmail: {n}@muster.de\n\n")
        return tool.subprocess.CompletedProcess(cmd, 0, out, "")


@pytest.fixture
def cli(tmp_path, monkeypatch):
    monkeypatch.setattr(tool, "HOME", tmp_path)
    (tmp_path / "invite").mkdir()
    (tmp_path / "invite.json").write_text(json.dumps({"start_url": "https://start.muster.de", "valid": "7d",
                                                      "customer": "Muster GmbH", "locale": "de_DE",
                                                      "sso_url": "https://sso.muster.de"}))
    (tmp_path / "authelia").mkdir()
    con = sqlite3.connect(tmp_path / "authelia" / "db.sqlite3")
    con.executescript("CREATE TABLE totp_configurations (username TEXT, created_at TEXT, last_used_at TEXT);"
                      "CREATE TABLE webauthn_credentials (username TEXT);")
    con.commit()
    con.close()
    totp = tool.totp_lib()
    monkeypatch.setattr(totp, "HOME", tmp_path)
    monkeypatch.setattr(totp, "STATE", tmp_path / "totp.json")
    states = tmp_path / "lib/private/havora-users"
    states.mkdir(parents=True)
    for name in ("anna", "ben"):
        (states / f"{name}.json").write_text(json.dumps({"created": True, "pwdLastSet": "100"}))
    dc = DC(anna={}, ben={"pwdLastSet": "200"}, chef={}, **{"havora-ldap-mail": {}})

    class Acl:
        @staticmethod
        def plan(run=None):
            return (None, None, None, None, {"CN=chef,CN=Users,DC=ad,DC=muster,DC=de": "chef",
                                             "CN=havora-ldap-mail,CN=Users,DC=ad,DC=muster,DC=de": "x"}, {})
    monkeypatch.setattr(tool, "load_reset_acl", lambda: Acl)
    monkeypatch.setattr("sys.stdin", io.StringIO(""))

    def add_totp(name):
        c = sqlite3.connect(tmp_path / "authelia" / "db.sqlite3")
        c.execute("INSERT INTO totp_configurations VALUES (?, '2026-11-01', NULL)", (name,))
        c.commit()
        c.close()
    return dc, add_totp, tmp_path


def test_invite_cli(cli, capsys):
    dc, add_totp, home = cli
    assert tool.invite(["anna"], run=dc, tty=False) == 0
    out, err = capsys.readouterr()
    url = next(line.strip() for line in out.splitlines() if "/i/" in line)
    assert url.startswith("https://start.muster.de/i/") and "gültig bis" in out
    token = url.rsplit("/", 1)[1]
    store = store_mod.Store(home / "invite")
    assert store.check(token)[1]["user"] == "anna" and token not in json.dumps(store.records())
    assert "Messenger" in err
    # Status zeigt die offene Einladung
    status = io.StringIO()
    tool.status(run=dc, out=status)
    rows = {line.split()[0]: line.split()[1:] for line in status.getvalue().splitlines()}
    assert rows["anna"][3].startswith("offen-bis-") and rows["ben"][3] == "-"
    # Neue Einladung widerruft die alte
    assert tool.invite(["anna"], valid="2h", run=dc, tty=False) == 0
    assert store.check(token) == (None, store_mod.REVOKED)
    assert tool.invite(["anna"], revoke=True) == 0
    status = io.StringIO()
    tool.status("anna", run=dc, out=status)
    assert status.getvalue().splitlines()[1].split()[4] == "widerrufen"


def test_invite_refuses(cli, capsys):
    dc, add_totp, home = cli
    assert tool.invite(["chef"], run=dc) == 1 and "Admin" in capsys.readouterr().err
    assert tool.invite(["havora-ldap-mail"], run=dc) == 1
    assert tool.invite(["fehlt"], run=dc) == 1
    assert tool.invite(["anna"], valid="99d", run=dc) == 2
    # ben: eigenes Passwort, aber kein zweiter Faktor: erlaubt
    assert tool.invite(["ben"], run=dc, tty=False) == 0
    capsys.readouterr()
    # mit TOTP: nur mit --force (und Rückfrage)
    add_totp("ben")
    assert tool.invite(["ben"], run=dc) == 1 and "--force" in capsys.readouterr().err
    assert tool.invite(["ben"], force=True, run=dc) == 1          # ohne Terminal und --yes
    assert tool.invite(["ben"], force=True, yes=True, run=dc, tty=False) == 0
    assert store_mod.Store(home / "invite").latest()["ben"]["force"] is True
    # anna: Erstpasswort gilt, vorab erzeugter TOTP: kein --force nötig
    add_totp("anna")
    assert tool.invite(["anna"], run=dc, tty=False) == 0


def test_invite_disabled(cli, capsys):
    dc, add_totp, home = cli
    (home / "invite.json").unlink()
    assert tool.invite(["anna"], run=dc) == 1 and "abgeschaltet" in capsys.readouterr().err


def test_invite_pdf(cli, capsys, tmp_path):
    core = os.environ.get("HAVORA_CORE_SRC", "/usr/share/havora-core")
    if importlib.util.find_spec("qrcode") is None or not (Path(core) / "havora" / "pdf.py").exists():
        pytest.skip("havora.pdf (havora-core) bzw. python3-qrcode fehlt")
    tool.CORE = core
    dc, add_totp, home = cli
    out = tmp_path / "pdf" / "einladung.pdf"
    out.parent.mkdir()
    assert tool.invite(["anna", "ben"], output=str(out), run=dc, allow_zfs=True) == 0
    data = out.read_bytes()
    assert data.startswith(b"%PDF") and b"/Count 2" in data and oct(out.stat().st_mode & 0o777) == "0o600"


def test_policy_error_mapping(monkeypatch):
    """Samba meldet die Passwortrichtlinie über LDAP als 53 mit 0000052D (E2E), Windows als 19."""
    ldb = pytest.importorskip("ldb")
    class Db:
        def __init__(self, err):
            self.err = err
        def modify(self, msg):
            raise ldb.LdbError(*self.err)
    d = hlp.Directory.__new__(hlp.Directory)
    for err, expected in (((53, "<0000052D: Unwilling to perform - check_password_restrictions: complexity>"),
                           hlp.PolicyError), ((19, "constraint"), hlp.PolicyError),
                          ((53, "connection not encrypted"), ldb.LdbError), ((50, "insufficient"), ldb.LdbError)):
        monkeypatch.setattr(d, "connect", lambda e=err: Db(e), raising=False)
        with pytest.raises(expected):
            d.set_password("CN=x,DC=y", "pw")


def test_server_ends_on_sigterm(tmp_path):
    # Im Container PID 1: ohne Handler bliebe SIGTERM wirkungslos und
    # podman stop tötete nach 10 s mit SIGKILL (Exit 137, Unit „Failed“)
    import signal
    import subprocess
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"listen": "127.0.0.1:0", "start_url": "https://start.muster.de",
                               "customer": "Muster", "locale": "de_DE", "links": [],
                               "authelia": {"digits": 6, "period": 30}}))
    env = dict(os.environ, HAVORA_INVITE_CONFIG=str(cfg), PYTHONPATH=str(LIB))
    proc = subprocess.Popen([sys.executable, str(INVITE / "invite_server.py")], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        assert "started" in proc.stdout.readline()
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=5) == 0
    finally:
        proc.kill()
        proc.wait()


def assert_links_new_tab(page, hint):
    """Absolute Links (andere Hosts) mit target, rel und Hinweis; sonst kein target."""
    links = re.findall(r"<a\b([^>]*)>(.*?)</a>", page, flags=re.S)
    assert links
    for attrs, inner in links:
        href = re.search(r'href="([^"]*)"', attrs).group(1)
        if href.startswith(("http://", "https://", "//")):
            assert 'target="_blank"' in attrs and "noopener" in attrs and hint in inner, href
        else:
            assert "target=" not in attrs, href


def test_all_pages_links_new_tab(app):
    """Alle Seiten der Einladung (de, en): Formulare ohne target, externe Links in neuem Tab."""
    app.cfg["links"] = [{"key": "webmail", "url": "https://webmail.muster.de"},
                        {"key": "sso", "url": "https://sso.muster.de"}]
    app.cfg["cert_url"] = "https://ca.muster.de/zertifikat/"
    session = {"user": "anna", "display_name": "Anna", "mail": "anna@muster.de", "csrf": "c",
               "totp_secret": "JBSWY3DPEHPK3PXP", "min_length": 12}
    for locale, hint in (("de_DE", "(öffnet in neuem Tab)"), ("en_GB", "(opens in a new tab)")):
        app.t = srv.invite_texts.texts(locale)
        assert_links_new_tab(app.done_page(), hint)
        # Formulare und Meldungen der Einladung bleiben im Tab
        for page in (app.password_page(session), app.totp_page(session), app.invalid()):
            assert "target=" not in page
