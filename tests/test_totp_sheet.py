"""TOTP-Erstausstattung und Einrichtungsblatt: havora-identity user totp, user sheet, user status."""
import base64
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
LIB = ROOT / "module" / "lib"
# havora.pdf aus havora-core: installiert bzw. Quellbaum (HAVORA_CORE_SRC, CI)
CORE = os.environ.get("HAVORA_CORE_SRC", "/usr/share/havora-core")
sys.path.insert(0, str(LIB))
import havora_totp  # noqa: E402


def load_tool():
    loader = importlib.machinery.SourceFileLoader("havora_identity_totp", str(ROOT / "sbin" / "havora-identity"))
    spec = importlib.util.spec_from_loader("havora_identity_totp", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


tool = load_tool()
tool.LIB = str(LIB)
tool.CORE = CORE
have_core = importlib.util.find_spec("qrcode") is not None and (Path(CORE) / "havora" / "pdf.py").exists()
needs_core = pytest.mark.skipif(not have_core, reason="havora.pdf (havora-core >= 0.17.0) bzw. python3-qrcode fehlt")


class Authelia:
    """authelia storage user totp … im Container, mit echter SQLite-Datenbank (nur Metadaten)."""

    def __init__(self, db):
        self.db, self.secrets, self.calls, self.tick = db, {}, [], 0
        con = sqlite3.connect(db)
        con.executescript("""
            CREATE TABLE totp_configurations (id INTEGER PRIMARY KEY, created_at DATETIME NOT NULL,
                last_used_at DATETIME NULL, username VARCHAR(100) NOT NULL UNIQUE, issuer VARCHAR(100),
                algorithm VARCHAR(6), digits INTEGER, period INTEGER, secret BLOB NOT NULL);
            CREATE TABLE webauthn_credentials (id INTEGER PRIMARY KEY, username VARCHAR(100) NOT NULL);
        """)
        con.commit()
        con.close()

    def sql(self, statement, *args):
        con = sqlite3.connect(self.db)
        con.execute(statement, args)
        con.commit()
        con.close()

    def uri(self, name):
        return (f"otpauth://totp/sso.muster.de:{name}?algorithm=SHA1&digits=6&issuer=sso.muster.de&period=30"
                f"&secret={self.secrets[name]}")

    def add(self, name, used=False):
        """TOTP, den der Nutzer selbst eingerichtet hat."""
        self.secrets[name] = base64.b32encode(secrets.token_bytes(32)).decode().rstrip("=")
        self.tick += 1
        self.sql("INSERT INTO totp_configurations (created_at, last_used_at, username, issuer, secret) "
                 "VALUES (?, ?, ?, 'sso.muster.de', x'00')", f"2026-11-01 10:00:{self.tick:02d}+00:00",
                 "2026-11-01 11:00:00+00:00" if used else None, name)

    def use(self, name):
        self.sql("UPDATE totp_configurations SET last_used_at = '2026-11-01 12:00:00+00:00' WHERE username = ?", name)

    def __call__(self, cmd, **kw):
        args = cmd[cmd.index("authelia") + 1:-2]
        self.calls.append(args)
        if args[:4] == ["storage", "user", "totp", "generate"]:
            name = args[4]
            if name in self.secrets and "--force" not in args:
                return subprocess.CompletedProcess(cmd, 1, "", f"Error: {name} already has a TOTP configuration")
            self.sql("DELETE FROM totp_configurations WHERE username = ?", name)
            self.secrets.pop(name, None)
            self.add(name)
            return subprocess.CompletedProcess(
                cmd, 0, f"Successfully generated TOTP configuration for user '{name}' with URI '{self.uri(name)}'\n", "")
        if args[:5] == ["storage", "user", "totp", "export", "uri"]:
            out = "".join(self.uri(n) + "\n" for n in self.secrets)
            return subprocess.CompletedProcess(cmd, 0, out + f"\n\nSuccessfully exported {len(self.secrets)}\n", "")
        raise AssertionError(args)


class DC:
    """ldbsearch über havora-samba-exec."""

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
                    f"whenCreated: {a.get('whenCreated', '20261101100000.0Z')}\ndisplayName: {n.title()}\n"
                    f"mail: {n}@muster.de\n")
            out += "".join(f"memberOf: CN={g},CN=Users,DC=ad,DC=muster,DC=de\n" for g in a.get("groups", []))
            out += "\n"
        return subprocess.CompletedProcess(cmd, 0, out, "")


class Run:
    def __init__(self, dc, authelia):
        self.dc, self.authelia = dc, authelia

    def __call__(self, cmd, **kw):
        return self.authelia(cmd, **kw) if cmd[0] == "systemd-run" else self.dc(cmd, **kw)


def user(name, **kw):
    return dict({"username": name, "given_name": name.title(), "surname": "Muster",
                 "display_name": f"{name.title()} Muster", "email": f"{name}@muster.de", "groups": [],
                 "must_change_password": False, "password": f"Erst-Passwort-{name}-1"}, **kw)


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(tool, "HOME", tmp_path)
    monkeypatch.setattr(havora_totp, "HOME", tmp_path)
    monkeypatch.setattr(havora_totp, "STATE", tmp_path / "state" / "totp.json")
    (tmp_path / "authelia").mkdir()
    authelia = Authelia(tmp_path / "authelia" / "db.sqlite3")
    (tmp_path / "users.json").write_text(json.dumps({
        "sso_url": "https://sso.muster.de", "webmail_url": "https://webmail.muster.de", "customer": "Muster GmbH",
        "locale": "de_DE", "users": [user("anna"), user("ben"), user("carla")]}))
    states = tmp_path / "lib/private/havora-users"
    states.mkdir(parents=True)
    for name in ("anna", "ben", "carla"):
        (states / f"{name}.json").write_text(json.dumps({"created": True, "pwdLastSet": "100"}))
    dc = DC(anna={}, ben={}, carla={"pwdLastSet": "200"}, dora={},
            **{"havora-ldap-mail": {"groups": ["havora-service-accounts"]}, "Administrator": {}})
    run = Run(dc, authelia)
    # Rückfragen und PDF-Ausgabe nicht im Terminal
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    return run, authelia, dc


def generated(authelia):
    return [a[4] for a in authelia.calls if a[3] == "generate"]


def test_uri_parse_and_sheet_uri():
    uri = "otpauth://totp/sso.muster.de:anna?algorithm=SHA1&digits=6&issuer=sso.muster.de&period=30&secret=ABCDEF"
    totp = havora_totp.parse_uri(uri)
    assert totp == {"secret": "ABCDEF", "issuer": "sso.muster.de", "account": "anna", "algorithm": "SHA1",
                    "digits": 6, "period": 30}
    sheet = havora_totp.sheet_uri(totp, "Müller & Söhne GmbH", "anna")
    again = havora_totp.parse_uri(sheet)
    assert again["issuer"] == "Müller & Söhne GmbH" and again["account"] == "anna" and again["secret"] == "ABCDEF"
    assert sheet.startswith("otpauth://totp/M%C3%BCller%20%26%20S%C3%B6hne%20GmbH:anna?secret=ABCDEF&issuer=")


def test_app_issuer_survives_naive_parsers():
    assert havora_totp.app_issuer("Müller & Söhne GmbH") == "Müller und Söhne GmbH"
    assert havora_totp.app_issuer("A&B: 100% + mehr", "en_GB") == "A and B 100 mehr"
    assert havora_totp.app_issuer(" & ") == "und"
    assert havora_totp.app_issuer("::") == "Havora Workspace"
    # Wie pyotp 2.9: ganze URI dekodieren, dann zerlegen
    import urllib.parse
    issuer = havora_totp.app_issuer("Müller & Söhne GmbH")
    uri = urllib.parse.unquote(havora_totp.sheet_uri({"secret": "AB", "algorithm": "SHA1", "digits": 6, "period": 30},
                                                     issuer, "anna"))
    assert dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(uri).query))["issuer"] == issuer


def test_safe_hides_secret():
    assert "ABCDEF" not in havora_totp._safe("x otpauth://totp/a:b?secret=ABCDEF y secret=ABCDEF")


def test_provision_once_only_new_answer_users(env, capsys):
    run, authelia, dc = env
    authelia.add("ben")                       # ben hat schon einen eigenen TOTP
    assert tool.provision_answer_users(run=run) == 0
    out = capsys.readouterr().out
    assert generated(authelia) == ["anna"]    # carla: Erstpasswort geändert, dora: nicht aus der Antwortdatei
    assert "anna: TOTP vorab erzeugt" in out and "ben: kein TOTP vorab" in out and "carla: kein TOTP vorab" in out
    assert authelia.secrets["anna"] not in out and authelia.secrets["ben"] not in out
    state = json.loads(havora_totp.STATE.read_text())
    assert set(state) == {"anna", "ben", "carla"} and "created_at" in state["anna"]
    assert all(authelia.secrets["anna"] not in json.dumps(v) for v in state.values())
    # Zweiter Lauf: nichts mehr zu tun, kein Aufruf von Authelia oder DC
    authelia.calls.clear()
    assert tool.provision_answer_users(run=lambda cmd, **kw: pytest.fail(cmd)) == 0
    # Nutzer löscht seinen TOTP: havora erzeugt ihn nicht neu
    authelia.sql("DELETE FROM totp_configurations WHERE username = 'anna'")
    assert tool.provision_answer_users(run=run) == 0 and generated(authelia) == []


def test_provision_waits_for_authelia(env, capsys):
    run, authelia, dc = env
    os.remove(authelia.db)
    assert tool.provision_answer_users(run=run) == 0
    assert "später" in capsys.readouterr().out and not havora_totp.STATE.exists()


def test_totp_command_never_overwrites(env, capsys):
    run, authelia, dc = env
    authelia.add("anna")
    assert tool.totp_command(["anna"], run=run) == 1
    assert generated(authelia) == [] and "unverändert" in capsys.readouterr().out
    # --force ohne Terminal und ohne --yes: abgebrochen
    assert tool.totp_command(["anna"], force=True, run=run) == 1 and generated(authelia) == []
    old = authelia.secrets["anna"]
    assert tool.totp_command(["anna"], force=True, yes=True, run=run) == 0
    assert generated(authelia) == ["anna"] and authelia.secrets["anna"] != old
    assert ["storage", "user", "totp", "generate", "anna", "--force"] in authelia.calls
    out = capsys.readouterr().out
    assert "anna: TOTP ersetzt" in out and authelia.secrets["anna"] not in out


def test_totp_command_webauthn_and_system_accounts(env, capsys):
    run, authelia, dc = env
    authelia.sql("INSERT INTO webauthn_credentials (username) VALUES ('dora')")
    assert tool.totp_command(["dora"], run=run) == 1 and "Sicherheitsschlüssel" in capsys.readouterr().out
    assert tool.totp_command(["havora-ldap-mail"], run=run) == 1
    assert tool.totp_command(["Administrator"], run=run) == 1
    assert tool.totp_command(["fehlt"], run=run) == 1
    assert generated(authelia) == []
    # --all: alle aktiven Konten ohne zweiten Faktor, Dienst- und Systemkonten nie
    assert tool.totp_command([], all_users=True, run=run) == 0
    assert sorted(generated(authelia)) == ["anna", "ben", "carla"]


def test_status_column(env, capsys):
    run, authelia, dc = env
    tool.provision_answer_users(run=run)      # anna, ben, carla(nein: Erstpasswort geändert)
    authelia.use("ben")
    authelia.add("dora")
    out = io.StringIO()
    assert tool.status(run=run, out=out) == 0
    rows = {line.split()[0]: line.split()[1:] for line in out.getvalue().splitlines()}
    assert rows["NUTZER"] == ["PASSWORTWECHSEL", "ERSTPASSWORT", "TOTP", "EINLADUNG", "KONTO"]
    assert rows["anna"] == ["-", "gilt", "vorab-ungenutzt", "-", "aktiv"]
    assert rows["ben"] == ["-", "gilt", "vorab-genutzt", "-", "aktiv"]
    assert rows["carla"] == ["-", "geändert", "-", "-", "aktiv"]
    assert rows["dora"] == ["-", "-", "eigenes", "-", "aktiv"]
    # Konto neu angelegt (anderes whenCreated): der TOTP gilt nicht mehr als vorab erzeugt
    dc.accounts["anna"]["whenCreated"] = "20261102100000.0Z"
    out = io.StringIO()
    tool.status("anna", run=run, out=out)
    assert out.getvalue().splitlines()[1].split()[3] == "eigenes"


def test_status_json_and_checklist(env, tmp_path):
    """user status --json für scripts/checklist (Punkt Einrichtungsblätter der Checkliste)."""
    run, authelia, dc = env
    tool.provision_answer_users(run=run)
    authelia.use("ben")
    out = io.StringIO()
    assert tool.status(run=run, out=out, as_json=True) == 0
    rows = {r["user"]: r for r in json.loads(out.getvalue())}
    assert rows["anna"] == {"user": "anna", "password_change": "-", "initial_password": "gilt",
                            "totp": "vorab-ungenutzt", "invite": "-", "account": "aktiv"}
    # scripts/checklist mit einem nachgebauten havora-identity
    fake = tmp_path / "havora-identity"

    def checklist(output, rc=0):
        fake.write_text(f"#!/bin/sh\ncat <<'J'\n{output}\nJ\nexit {rc}\n")
        fake.chmod(0o755)
        script = (ROOT / "module" / "scripts" / "checklist").read_text().replace("/usr/sbin/havora-identity",
                                                                                 str(fake))
        return subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
    done = checklist(out.getvalue())
    assert done.returncode == 0
    assert done.stdout.startswith('1 "Einrichtungsblätter für Nutzer" 1 Nutzer noch ohne erste Anmeldung (anna): ')
    assert "user sheet --all" in done.stdout and "user invite" in done.stdout
    done = checklist(json.dumps([dict(rows["anna"], totp="vorab-genutzt")]))
    assert done.stdout.startswith('0 "Einrichtungsblätter für Nutzer"')
    assert checklist("[]", rc=1).stdout.startswith('1 "Einrichtungsblätter für Nutzer" Stand von TOTP unbekannt')
    assert checklist("kaputt", rc=1).returncode == 1


def decode_qr(pdf_path):
    """QR-Codes der ersten Seite: pdftoppm + zbarimg (Debian) bzw. zxing-cpp (pip)."""
    if not shutil.which("pdftoppm"):
        pytest.skip("pdftoppm (poppler-utils) fehlt")
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(["pdftoppm", "-r", "200", "-png", "-f", "1", "-l", "1", str(pdf_path), f"{d}/s"], check=True)
        png = next(Path(d).glob("s*.png"))
        if shutil.which("zbarimg"):
            out = subprocess.run(["zbarimg", "--raw", "-q", str(png)], capture_output=True, text=True)
            return out.stdout.splitlines()
        try:
            import zxingcpp
            from PIL import Image
        except ImportError:
            pytest.skip("zbarimg bzw. zxing-cpp fehlt")
        return [r.text for r in zxingcpp.read_barcodes(Image.open(png))]


def page_text(pdf_bytes):
    streams = re.findall(rb">>\nstream\n(.*?)\nendstream", pdf_bytes, re.DOTALL)
    return b"\n".join(zlib.decompress(m) for m in streams).decode("latin-1")


@needs_core
def test_sheet_generates_qr_matches_uri(env, tmp_path, capsys):
    run, authelia, dc = env
    target = tmp_path / "out" / "anna.pdf"
    target.parent.mkdir()
    assert tool.sheet(["anna"], output=str(target), run=run) == 0
    assert oct(target.stat().st_mode & 0o777) == "0o600"
    secret = authelia.secrets["anna"]
    uri = havora_totp.sheet_uri(havora_totp.parse_uri(authelia.uri("anna")), "Muster GmbH", "anna")
    assert decode_qr(target) == [uri]
    assert havora_totp.parse_uri(uri)["secret"] == secret and "issuer=Muster%20GmbH" in uri
    text = page_text(target.read_bytes())
    for expected in ("Muster GmbH", "(anna) Tj", "Erst-Passwort-anna-1", "https://sso.muster.de",
                     "https://webmail.muster.de", secret[:4] + " " + secret[4:8], "Einrichtungsblatt f\\374r Anna Muster",
                     "vernichten"):
        assert expected in text, expected
    err = capsys.readouterr()
    assert secret not in err.out + err.err and "WARNUNG" in err.err
    # Erneut erzeugen: derselbe Schlüssel aus Authelia, kein neuer
    again = tmp_path / "out" / "anna2.pdf"
    assert tool.sheet(["anna"], output=str(again), run=run) == 0
    assert generated(authelia) == ["anna"] and decode_qr(again) == [uri]
    # Nach der ersten Anmeldung mit TOTP: nicht mehr ausgeben
    authelia.use("anna")
    third = tmp_path / "out" / "anna3.pdf"
    assert tool.sheet(["anna"], output=str(third), run=run) == 1 and not third.exists()
    assert "--regenerate" in capsys.readouterr().err
    # --regenerate (bestätigt): neuer Schlüssel
    assert tool.sheet(["anna"], output=str(third), regenerate=True, yes=True, run=run) == 0
    assert authelia.secrets["anna"] != secret
    assert havora_totp.parse_uri(decode_qr(third)[0])["secret"] == authelia.secrets["anna"]


@needs_core
def test_sheet_pyotp_code(env, tmp_path):
    pyotp = pytest.importorskip("pyotp")
    run, authelia, dc = env
    target = tmp_path / "b.pdf"
    assert tool.sheet(["ben"], output=str(target), run=run) == 0
    totp = pyotp.parse_uri(decode_qr(target)[0])
    assert totp.now() == pyotp.TOTP(authelia.secrets["ben"]).now()


@needs_core
def test_sheet_refuses_own_factor_and_several_users(env, tmp_path, capsys):
    run, authelia, dc = env
    authelia.add("ben")
    target = tmp_path / "alle.pdf"
    # carla: Erstpasswort geändert → Blatt ohne Passwort; ben: eigener TOTP → nicht auf dem Blatt
    assert tool.sheet(["anna", "ben", "carla"], output=str(target), run=run) == 1
    data = target.read_bytes()
    assert b"/Count 2" in data
    text = page_text(data)
    assert "Erst-Passwort-anna-1" in text and "Erst-Passwort-carla-1" not in text and "bisheriges Passwort" in text
    err = capsys.readouterr().err
    assert "ben hat schon einen zweiten Faktor" in err and "Ohne Erstpasswort" in err and "carla" in err
    assert generated(authelia) == ["anna", "carla"]


@needs_core
def test_sheet_must_change_hint_and_english(env, tmp_path, capsys):
    run, authelia, dc = env
    dc.accounts["anna"]["pwdLastSet"] = "0"
    (tmp_path / "lib/private/havora-users/anna.json").write_text(json.dumps({"created": True, "pwdLastSet": "0"}))
    data = json.loads((tmp_path / "users.json").read_text())
    data["locale"] = "en_GB"
    (tmp_path / "users.json").write_text(json.dumps(data))
    target = tmp_path / "a.pdf"
    assert tool.sheet(["anna"], output=str(target), run=run) == 0
    text = page_text(target.read_bytes())
    assert "Windows asks for a new password" in text and "Setup sheet for Anna Muster" in text
    assert "Passwortwechsel ausstehend (anna)" in capsys.readouterr().err


@needs_core
def test_sheet_output_checks(env, tmp_path, capsys, monkeypatch):
    run, authelia, dc = env

    class Tty(io.StringIO):
        def isatty(self):
            return True
    monkeypatch.setattr("sys.stdout", Tty())
    assert tool.sheet(["anna"], run=run) == 1
    assert "nicht ins Terminal" in capsys.readouterr().err and generated(authelia) == []
    existing = tmp_path / "da.pdf"
    existing.write_bytes(b"x")
    assert tool.sheet(["anna"], output=str(existing), run=run) == 1 and generated(authelia) == []


@needs_core
def test_sheet_text_contrast_for_black_and_white_print():
    """Text nur in Farben mit mindestens 4,5:1 gegen Weiß und Gischt (wie der Ausdruck in havora-core)."""
    sys.path.insert(0, CORE)
    import havora_sheet
    from havora import pdf
    totp = {"secret": "A" * 52, "issuer": "x", "account": "anna", "algorithm": "SHA1", "digits": 6, "period": 30}
    for must_change in (False, True):
        page = havora_sheet._page({"customer": "Muster GmbH", "display_name": "Anna Muster", "account": "anna",
                                   "email": "anna@muster.de", "password": "Erst-Passwort-1", "must_change": must_change,
                                   "sso_url": "https://sso.muster.de", "webmail_url": "https://webmail.muster.de",
                                   "locale": "de_DE", "issuer": "Muster GmbH", "totp": totp,
                                   "uri": "otpauth://totp/x:anna?secret=AAAA", "date": "01.11.2026"}, None)
        color = None
        for op in page.ops:
            if op.endswith(" rg"):
                color = tuple(float(v) for v in op.split()[:3])
            elif op.startswith("BT"):
                for ground in (pdf.WHITE, pdf.GISCHT):
                    assert pdf.contrast(color, ground) >= 4.5, (op, color)


@needs_core
def test_sheet_certificate_page(env, tmp_path, monkeypatch):
    """Seite „Zertifikat einrichten“ von havora-pki (download.json): Adresse und Fingerabdruck auf dem Blatt."""
    run, authelia, dc = env
    info = tmp_path / "download.json"
    monkeypatch.setattr(tool, "PKI_DOWNLOAD", info)
    plain = tmp_path / "ohne.pdf"
    assert tool.sheet(["anna"], output=str(plain), run=run) == 0
    assert "zertifikat" not in page_text(plain.read_bytes()).lower()
    fp = "ab" * 31 + "cd"
    info.write_text(json.dumps({"url": "https://ca.muster.de/zertifikat/", "mode": "internal", "fingerprint": fp}))
    assert tool.pki_download() == {"url": "https://ca.muster.de/zertifikat/", "mode": "internal", "fingerprint": fp}
    target = tmp_path / "intern.pdf"
    assert tool.sheet(["ben"], output=str(target), run=run) == 0
    text = page_text(target.read_bytes())
    assert "https://ca.muster.de/zertifikat/" in text and "vor der Anmeldung einrichten" in text
    assert ":".join(["AB"] * 16) in text and ":".join(["AB"] * 15 + ["CD"]) in text
    # Kaputte bzw. fremde Angaben: kein Hinweis
    info.write_text(json.dumps({"url": "https://x/", "fingerprint": "zz"}))
    assert tool.pki_download() is None


def test_sheet_certificate_fits_page():
    """Mit Zertifikat, ausstehendem Wechsel und Webmail (längste Fassung) bleibt alles über der Fußzeile."""
    if not (Path(CORE) / "havora" / "pdf.py").exists():
        pytest.skip("havora.pdf fehlt")
    sys.path.insert(0, CORE)
    import havora_sheet
    from havora import pdf
    boxes = []
    texts = []

    class Page(pdf.Page):
        def rect(self, x, y, w, h, **kw):
            boxes.append(y + h)
            return super().rect(x, y, w, h, **kw)

        def text(self, x, y, text, *a, **kw):
            texts.append((y, text))
            return super().text(x, y, text, *a, **kw)
    for locale in ("de_DE", "en_GB"):
        boxes.clear()
        texts.clear()
        original = havora_sheet.Page
        havora_sheet.Page = Page
        try:
            havora_sheet._page({
                "customer": "Muster & Söhne Steuerberatungsgesellschaft mbH", "display_name": "Anna Muster",
                "account": "anna", "email": "anna@muster.de", "password": "x" * 32, "must_change": True,
                "sso_url": "https://sso.muster.de", "webmail_url": "https://webmail.muster.de", "locale": locale,
                "issuer": "Muster", "uri": "otpauth://totp/x?secret=AB",
                "totp": {"secret": "A" * 32, "digits": 6, "period": 30, "algorithm": "SHA1"}, "date": "01.01.2026",
                "cert": {"url": "https://start.muster-steuerberatung.de/zertifikat/", "mode": "internal",
                         "fingerprint": "ab" * 32}}, None)
        finally:
            havora_sheet.Page = original
        footer = max(y for y, t in texts if t.startswith("Havora Workspace"))
        body = max(y for y, t in texts if not t.startswith("Havora Workspace"))
        assert max(boxes) < footer - 8 and body < footer - 8, (locale, max(boxes), body, footer)



# --- PDF holen: Einmal-Link (havora-proxy download offer) bzw. scp ----------

class Tty(io.StringIO):
    def isatty(self):
        return True


def test_scp_hint_echter_nutzer_und_adresse():
    env = {"SUDO_USER": "thorsten", "SSH_CONNECTION": "192.0.2.5 50000 198.51.100.7 22"}
    assert tool.scp_hint("/dev/shm/einrichtung.pdf", env) == [
        "am Server: sudo chown thorsten /dev/shm/einrichtung.pdf",
        "am eigenen Rechner: scp thorsten@198.51.100.7:/dev/shm/einrichtung.pdf .",
        "danach am Server: sudo rm /dev/shm/einrichtung.pdf"]
    run = lambda argv, **kw: subprocess.CompletedProcess(argv, 0, "2001:db8::7 10.0.0.5\n", "")  # noqa: E731
    assert tool.scp_hint("/dev/shm/x.pdf", {}, run)[0] == "am eigenen Rechner: scp root@[2001:db8::7]:/dev/shm/x.pdf ."


def test_deliver_fragt_im_terminal_und_bietet_an(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(tool, "SHM", str(tmp_path))
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True)
    calls = []

    def run(argv, **kw):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")
    path = str(tmp_path / "einrichtung.pdf")
    which = lambda name: "/usr/sbin/" + name  # noqa: E731
    assert tool.deliver(path, None, run, Tty("\n"), which, env={}) == 0
    assert calls == [["havora-proxy", "download", "offer", path]]
    assert "Einmal-Link" in capsys.readouterr().err
    # Abgelehnt: Befehl zum Nachholen und scp
    calls.clear()
    tool.deliver(path, None, run, Tty("n\n"), which, env={"SSH_CONNECTION": "a b 192.0.2.1 22"})
    err = capsys.readouterr().err
    assert calls == [] and f"havora-proxy download offer {path}" in err and f"scp root@192.0.2.1:{path} ." in err
    # Ohne Terminal: nicht fragen, nur Hinweise; --offer ohne Frage
    tool.deliver(path, None, run, io.StringIO(""), which, env={"SSH_CONNECTION": "a b 192.0.2.1 22"})
    assert calls == []
    tool.deliver(path, True, run, io.StringIO(""), which, env={})
    assert calls == [["havora-proxy", "download", "offer", path]]


def test_deliver_ohne_proxy_oder_ausserhalb_shm(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(tool, "SHM", str(tmp_path / "shm"))
    env = {"SSH_CONNECTION": "a b 192.0.2.1 22"}

    def run(argv, **kw):
        raise AssertionError(argv)
    # Datei nicht in /dev/shm: nur scp
    tool.deliver(str(tmp_path / "x.pdf"), True, run, Tty(""), lambda n: "/usr/sbin/" + n, env=env)
    err = capsys.readouterr().err
    assert "nur für Dateien direkt in" in err and "scp root@192.0.2.1:" in err
    # havora-proxy fehlt: keine Frage, nur scp
    tool.deliver(str(tmp_path / "shm" / "x.pdf"), None, run, Tty(""), lambda n: None, env=env)
    err = capsys.readouterr().err
    assert "download offer" not in err and "scp root@192.0.2.1:" in err
    # älteres havora-proxy (unbekannter Befehl): Hinweis und scp

    def old(argv, **kw):
        return subprocess.CompletedProcess(argv, 2, "", "")
    tool.deliver(str(tmp_path / "shm" / "x.pdf"), True, old, Tty(""), lambda n: "/usr/sbin/" + n, env=env)
    err = capsys.readouterr().err
    assert "havora-proxy >= 0.16.0" in err and "scp root@192.0.2.1:" in err


def test_deliver_fragt_nicht_bei_abgefangenem_stderr(tmp_path, monkeypatch, capsys):
    """#89: stdin am Terminal, stderr abgefangen (havora-einrichten): keine unsichtbare Frage."""
    monkeypatch.setattr(tool, "SHM", str(tmp_path))

    class Hangs(Tty):
        def readline(self):
            raise AssertionError("readline: Frage ist unsichtbar, wartet unbegrenzt")
    run = lambda argv, **kw: subprocess.CompletedProcess(argv, 0, "", "")  # noqa: E731
    path = str(tmp_path / "einrichtung.pdf")
    assert tool.deliver(path, None, run, Hangs(""), lambda n: "/usr/sbin/" + n, env={}) == 0
    err = capsys.readouterr().err
    assert "[J/n]" not in err and f"havora-proxy download offer {path}" in err
    assert tool.confirm("Neuen TOTP-Schlüssel erzeugen?", stdin=Hangs("")) is False
    assert "nur mit --yes" in capsys.readouterr().err


@pytest.mark.skipif(not hasattr(os, "openpty"), reason="ohne pty")
def test_deliver_haengt_nicht_unter_havora_einrichten(tmp_path):
    """#89 nachgestellt: Aufruf wie havora-einrichten (capture_output, stdin ist das geerbte Terminal)."""
    import pty
    child = tmp_path / "child.py"
    child.write_text(
        "import importlib.machinery, importlib.util, sys\n"
        f"loader = importlib.machinery.SourceFileLoader('hi', {str(ROOT / 'sbin' / 'havora-identity')!r})\n"
        "spec = importlib.util.spec_from_loader('hi', loader)\n"
        "m = importlib.util.module_from_spec(spec)\n"
        "loader.exec_module(m)\n"
        f"m.SHM = {str(tmp_path)!r}\n"
        "run = lambda argv, **kw: (_ for _ in ()).throw(AssertionError(argv))\n"
        f"m.deliver({str(tmp_path / 'x.pdf')!r}, None, run, which=lambda n: '/usr/sbin/' + n,\n"
        "          env={'SSH_CONNECTION': 'a b 192.0.2.1 22'})\n")
    leader, follower = pty.openpty()
    try:
        result = subprocess.run([sys.executable, str(child)], stdin=follower, capture_output=True, text=True,
                                start_new_session=True, timeout=30)
    finally:
        os.close(leader)
        os.close(follower)
    assert result.returncode == 0, result.stderr
    assert "[J/n]" not in result.stderr and "scp root@192.0.2.1:" in result.stderr
