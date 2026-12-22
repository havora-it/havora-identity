"""scripts/users (Nutzer der Antwortdatei im AD) und havora-identity credentials."""
import importlib.machinery
import importlib.util
import io
import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(ROOT / path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


users = load("users", "module/scripts/users")
tool = load("havora_identity", "sbin/havora-identity")


class FakeAD:
    def __init__(self):
        self.accounts, self.groups, self.calls = {}, {"domain admins": set()}, []

    def user(self, name):
        a = self.accounts.get(name)
        if a is None:
            return None
        groups = {g for g, members in self.groups.items() if name in members} | {"domain users"}
        return dict(a, dn=f"CN={name},CN=Users", groups=groups)

    def create(self, user, password, ou=None):
        self.calls.append(("create", user["username"]) + ((ou,) if ou else ()))
        self.accounts[user["username"]] = {"givenName": user["given_name"], "sn": user["surname"],
                                           "displayName": f"{user['given_name']} {user['surname']}",
                                           "mail": user["email"], "pwdLastSet": "100", "password": password}

    def set(self, dn, attr, value):
        self.calls.append(("set", dn, attr))
        self.accounts[dn[3:].split(",")[0]][attr] = value

    def group_exists(self, group):
        return group.lower() in self.groups

    def create_group(self, group, ou=None):
        self.calls.append(("group", group) + ((ou,) if ou else ()))
        self.groups[group.lower()] = set()

    def add_member(self, group, name):
        self.calls.append(("member", group, name))
        self.groups[group.lower()].add(name)

    def marked_ou(self, marker):
        return None


def anna(**kw):
    return dict({"username": "anna", "given_name": "Anna", "surname": "Muster", "display_name": "Anna Muster",
                 "email": "anna@muster.de", "groups": ["Domain Admins", "Buchhaltung"], "password": "Erst-Passwort-1"}, **kw)


def test_create_attributes_groups_then_idempotent(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(users, "STATE", tmp_path)
    ad = FakeAD()
    assert users.sync(ad, [anna()]) == (3, 0)   # angelegt, 2 Gruppen
    assert ad.accounts["anna"]["password"] == "Erst-Passwort-1"
    assert ad.groups["domain admins"] == {"anna"} and ad.groups["buchhaltung"] == {"anna"}
    assert ("group", "Buchhaltung") in ad.calls
    assert "Erst-Passwort-1" not in capsys.readouterr().out
    ad.calls.clear()
    assert users.sync(ad, [anna()]) == (0, 0) and ad.calls == []


def test_answer_change_applied_ad_change_kept(tmp_path, monkeypatch):
    monkeypatch.setattr(users, "STATE", tmp_path)
    ad = FakeAD()
    users.sync(ad, [anna()])
    # Änderung im AD (SAMADCON): bleibt, solange die Antwortdatei gleich bleibt
    ad.accounts["anna"]["mail"] = "a.muster@muster.de"
    ad.groups["buchhaltung"].discard("anna")
    assert users.sync(ad, [anna()]) == (0, 0)
    assert ad.accounts["anna"]["mail"] == "a.muster@muster.de" and "anna" not in ad.groups["buchhaltung"]
    # Änderung in der Antwortdatei: übernommen, neue Gruppe hinzu, nichts entfernt
    assert users.sync(ad, [anna(display_name="Dr. Anna Muster", groups=["Domain Admins", "Buchhaltung", "Chef"])]) \
        == (2, 0)
    assert ad.accounts["anna"]["displayName"] == "Dr. Anna Muster" and ad.groups["chef"] == {"anna"}
    assert users.sync(ad, [anna(groups=[])]) == (1, 0)   # nur der Anzeigename zurück
    assert ad.groups["chef"] == {"anna"} and ad.groups["domain admins"] == {"anna"}


def test_removed_or_deleted_users_untouched(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(users, "STATE", tmp_path)
    ad = FakeAD()
    users.sync(ad, [anna(), anna(username="ben", email="ben@muster.de")])
    # aus der Antwortdatei entfernt: keine Aktion
    ad.calls.clear()
    assert users.sync(ad, [anna()]) == (0, 0) and ad.calls == [] and "ben" in ad.accounts
    # im AD gelöscht: nicht neu angelegt
    del ad.accounts["ben"]
    assert users.sync(ad, [anna(), anna(username="ben", email="ben@muster.de")]) == (0, 0)
    assert "ben" not in ad.accounts and "nicht neu angelegt" in capsys.readouterr().out


def test_existing_account_no_password_and_errors_isolated(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(users, "STATE", tmp_path)
    ad = FakeAD()
    ad.accounts["anna"] = {"givenName": "A", "sn": "M", "displayName": "A M", "mail": None, "pwdLastSet": "5",
                           "password": "alt"}
    original = ad.create

    def create(user, password):
        if user["username"] == "kaputt":
            raise RuntimeError(f"password {password} too weak")
        original(user, password)
    ad.create = create
    changes, errors = users.sync(ad, [anna(groups=[]), anna(username="kaputt", password="schwach")])
    assert errors == 1 and changes == 4 and ad.accounts["anna"]["password"] == "alt"
    assert json.loads((tmp_path / "anna.json").read_text())["created"] is False
    out = capsys.readouterr().out
    assert "FEHLER kaputt" in out and "Konto bestand schon" in out


def setup_tool(tmp_path, monkeypatch, state):
    monkeypatch.setattr(tool, "HOME", tmp_path)
    (tmp_path / "users.json").write_text(json.dumps({"sso_url": "https://sso.muster.de", "users": [anna()]}))
    if state is not None:
        (tmp_path / "lib/private/havora-users").mkdir(parents=True)
        (tmp_path / "lib/private/havora-users/anna.json").write_text(json.dumps(state))


def ldb(value):
    def run(cmd, **kw):
        if value is None:
            return subprocess.CompletedProcess(cmd, 1, "", "kein Container")
        return subprocess.CompletedProcess(cmd, 0, f"dn: CN=anna\npwdLastSet: {value}\n" if value else "", "")
    return run


def test_credentials(tmp_path, monkeypatch):
    setup_tool(tmp_path, monkeypatch, {"created": True, "pwdLastSet": "100"})
    out = io.StringIO()
    assert tool.credentials("anna", ldb("100"), out) == 0
    text = out.getvalue()
    assert "https://sso.muster.de" in text and "Erst-Passwort-1" in text and "anna@muster.de" in text
    out = io.StringIO()
    assert tool.credentials("anna", ldb("200"), out) == 1   # inzwischen geändert
    assert "Erst-Passwort-1" not in out.getvalue() and "gilt nicht mehr" in out.getvalue()
    out = io.StringIO()
    assert tool.credentials("anna", ldb(None), out) == 0 and "ungeprüft" in out.getvalue()
    assert tool.credentials("anna", ldb(""), io.StringIO()) == 1   # im AD gelöscht
    assert tool.credentials("ben", ldb("100"), io.StringIO()) == 1


def test_credentials_without_initial_password(tmp_path, monkeypatch):
    setup_tool(tmp_path, monkeypatch, {"created": False})
    out = io.StringIO()
    assert tool.credentials("anna", ldb("100"), out) == 1 and "Erst-Passwort-1" not in out.getvalue()
    (tmp_path / "neu").mkdir()
    setup_tool(tmp_path / "neu", monkeypatch, None)
    assert tool.credentials("anna", ldb("100"), io.StringIO()) == 1


def test_initial_password_policy(tmp_path, monkeypatch, capsys):
    """Mindestlänge 12 und Komplexität (scripts/password-policy); havora erzeugt 32 Zeichen mit A-Z, a-z, 0-9."""
    assert users.policy_problem("Abcdefghij1") == "kürzer als 12 Zeichen"
    assert users.policy_problem("abcdefghijkl").startswith("nicht komplex")
    assert users.policy_problem("Abcdefghijk1") is None
    assert users.policy_problem("Kaffee-mit-3-Zucker") is None   # Passphrase
    assert users.policy_problem("aB3" + "x" * 29) is None
    monkeypatch.setattr(users, "STATE", tmp_path)
    ad = FakeAD()
    assert users.sync(ad, [anna(password="Kurz-1")]) == (0, 1) and "anna" not in ad.accounts
    assert "kürzer als 12 Zeichen" in capsys.readouterr().out


def test_must_change_password_on_create(tmp_path, monkeypatch, capsys):
    """must_change_password: pwdLastSet=0 gleich nach dem Anlegen, der Stand merkt sich 0 (Erstpasswort gilt)."""
    monkeypatch.setattr(users, "STATE", tmp_path)
    ad = FakeAD()
    users.sync(ad, [anna(must_change_password=True), anna(username="ben", groups=[])])
    assert ad.accounts["anna"]["pwdLastSet"] == "0" and ad.accounts["ben"]["pwdLastSet"] == "100"
    assert json.loads((tmp_path / "anna.json").read_text())["pwdLastSet"] == "0"
    out = capsys.readouterr().out
    assert "anna: Passwortwechsel bei der ersten Anmeldung gesetzt" in out
    assert "anna: Hinweis: Admins" in out and "ben: Hinweis" not in out
    # Nur beim Anlegen: ein späterer Wechsel bleibt unberührt
    ad.accounts["anna"]["pwdLastSet"] = "300"
    ad.calls.clear()
    users.sync(ad, [anna(must_change_password=True)])
    assert ad.accounts["anna"]["pwdLastSet"] == "300" and ad.calls == []


class FakeDC:
    """ldbsearch/ldbmodify über havora-samba-exec für havora-identity user."""

    def __init__(self, **accounts):
        self.accounts = accounts   # name -> {"pwdLastSet", "uac", "groups"}
        self.modified = []

    def entry(self, name):
        a = self.accounts[name]
        text = f"dn: CN={name},CN=Users,DC=ad,DC=muster,DC=de\nsAMAccountName: {name}\n"
        text += f"pwdLastSet: {a['pwdLastSet']}\nuserAccountControl: {a.get('uac', 512)}\n"
        for g in a.get("groups", []):
            text += f"memberOf: CN={g},CN=Users,DC=ad,DC=muster,DC=de\n"
        return text + "\n"

    def __call__(self, cmd, **kw):
        if cmd[1] == "ldbmodify":
            dn = kw["input"].split("\n")[0][4:]
            value = kw["input"].strip().split("pwdLastSet: ")[-1]
            name = dn[3:].split(",")[0]
            self.modified.append((name, value))
            self.accounts[name]["pwdLastSet"] = "0" if value == "0" else "500"
            return subprocess.CompletedProcess(cmd, 0, "Modified 1 records successfully\n", "")
        expression = cmd[4]
        names = [n for n in self.accounts if f"sAMAccountName={n})" in expression] \
            if "sAMAccountName=" in expression else list(self.accounts)
        return subprocess.CompletedProcess(cmd, 0, "".join(self.entry(n) for n in names), "")


def no_acl(cmd, **kw):
    raise OSError("kein DC")


def test_must_change_and_undo(tmp_path, monkeypatch):
    setup_tool(tmp_path, monkeypatch, {"created": True, "pwdLastSet": "100"})
    dc = FakeDC(anna={"pwdLastSet": "100"})
    out = io.StringIO()
    assert tool.must_change("anna", run=dc, acl_run=no_acl, out=out) == 0
    assert dc.modified == [("anna", "0")] and "Windows" in out.getvalue()
    # Erstpasswort gilt weiter: Stand führt pwdLastSet mit
    assert json.loads((tmp_path / "lib/private/havora-users/anna.json").read_text())["pwdLastSet"] == "0"
    out = io.StringIO()
    assert tool.credentials("anna", dc, out) == 0
    assert "Erst-Passwort-1" in out.getvalue() and "Wechsel ausstehend" in out.getvalue()
    # Zweimal: nichts zu tun
    assert tool.must_change("anna", run=dc, acl_run=no_acl, out=io.StringIO()) == 0 and len(dc.modified) == 1
    out = io.StringIO()
    assert tool.must_change("anna", undo=True, run=dc, acl_run=no_acl, out=out) == 0
    assert dc.modified[-1] == ("anna", "-1") and "aufgehoben" in out.getvalue()
    out = io.StringIO()
    assert tool.credentials("anna", dc, out) == 0
    assert "Erst-Passwort-1" in out.getvalue() and "user must-change anna" in out.getvalue()
    assert tool.must_change("anna", undo=True, run=dc, acl_run=no_acl, out=io.StringIO()) == 0
    assert len(dc.modified) == 2


def test_must_change_after_password_changed(tmp_path, monkeypatch):
    """Hat der Nutzer sein Passwort schon geändert, bleibt das Erstpasswort ungültig."""
    setup_tool(tmp_path, monkeypatch, {"created": True, "pwdLastSet": "100"})
    dc = FakeDC(anna={"pwdLastSet": "200"})
    assert tool.must_change("anna", run=dc, acl_run=no_acl, out=io.StringIO()) == 0
    assert json.loads((tmp_path / "lib/private/havora-users/anna.json").read_text())["pwdLastSet"] == "geändert"
    out = io.StringIO()
    assert tool.credentials("anna", dc, out) == 1
    assert "Erst-Passwort-1" not in out.getvalue() and "Passwortwechsel bei der nächsten Anmeldung" in out.getvalue()


def test_must_change_again_after_own_password(tmp_path, monkeypatch):
    """must-change, Nutzer setzt eigenes Passwort, erneut must-change: Erstpasswort bleibt ungültig."""
    setup_tool(tmp_path, monkeypatch, {"created": True, "pwdLastSet": "100"})
    dc = FakeDC(anna={"pwdLastSet": "100"})
    tool.must_change("anna", run=dc, acl_run=no_acl, out=io.StringIO())
    dc.accounts["anna"]["pwdLastSet"] = "777"   # Passwort zurückgesetzt
    tool.must_change("anna", run=dc, acl_run=no_acl, out=io.StringIO())
    out = io.StringIO()
    tool.status(run=dc, out=out)
    assert out.getvalue().splitlines()[1].split() == ["anna", "ausstehend", "geändert", "?", "-", "aktiv"]
    assert tool.credentials("anna", dc, io.StringIO()) == 1
    tool.must_change("anna", undo=True, run=dc, acl_run=no_acl, out=io.StringIO())
    assert tool.credentials("anna", dc, io.StringIO()) == 1


def test_must_change_refused(tmp_path, monkeypatch, capsys):
    setup_tool(tmp_path, monkeypatch, None)
    dc = FakeDC(**{"havora-ldap-mail": {"pwdLastSet": "1", "groups": ["havora-service-accounts"]},
                   "dauer": {"pwdLastSet": "1", "uac": 512 | 0x10000}})
    assert tool.must_change("havora-ldap-mail", run=dc, acl_run=no_acl, out=io.StringIO()) == 1
    assert tool.must_change("dauer", run=dc, acl_run=no_acl, out=io.StringIO()) == 1
    assert tool.must_change("fehlt", run=dc, acl_run=no_acl, out=io.StringIO()) == 1
    assert dc.modified == []
    assert "läuft nie ab" in capsys.readouterr().err


def test_must_change_admin_warning(tmp_path, monkeypatch):
    setup_tool(tmp_path, monkeypatch, None)
    dc = FakeDC(chef={"pwdLastSet": "1", "groups": ["Domain Admins"]})

    class FakeAcl:
        @staticmethod
        def plan(run):
            return None, None, False, None, {"CN=chef,CN=Users,DC=ad,DC=muster,DC=de": "chef"}, {}
    monkeypatch.setattr(tool, "load_reset_acl", lambda: FakeAcl)
    out = io.StringIO()
    assert tool.must_change("chef", run=dc, out=out) == 0
    assert "WARNUNG: chef ist Admin" in out.getvalue() and dc.modified == [("chef", "0")]


def test_status(tmp_path, monkeypatch):
    setup_tool(tmp_path, monkeypatch, {"created": True, "pwdLastSet": "100"})
    dc = FakeDC(anna={"pwdLastSet": "0"}, ben={"pwdLastSet": "7", "uac": 514}, Guest={"pwdLastSet": "0", "uac": 514},
                **{"havora-authelia": {"pwdLastSet": "1", "groups": ["havora-service-accounts"]}})
    out = io.StringIO()
    assert tool.status(run=dc, out=out) == 0
    lines = out.getvalue().splitlines()
    # TOTP ?: ohne Datenbank von Authelia (Spalte im Einzelnen: test_totp_sheet.py)
    assert lines[0].split() == ["NUTZER", "PASSWORTWECHSEL", "ERSTPASSWORT", "TOTP", "EINLADUNG", "KONTO"]
    assert lines[1].split() == ["anna", "ausstehend", "geändert", "?", "-", "aktiv"]
    assert lines[2].split() == ["ben", "-", "-", "?", "-", "deaktiviert"] and len(lines) == 3
    assert tool.status("fehlt", run=FakeDC(), out=io.StringIO()) == 1


# --- Angriffe über Symlinks/harte Links (havora.safefs): user must-change läuft
# als root und schreibt den Stand in lib/private/havora-users (Dataset von
# hv-identity). Nur als root aussagekräftig (CI-Container).
ATTACKER = 65534  # nobody
needs_root = pytest.mark.skipif(os.geteuid() != 0, reason="Angriffstest braucht root (Container)")


def attacked_state(tmp_path, monkeypatch, state):
    setup_tool(tmp_path, monkeypatch, state)
    d = tmp_path / "lib/private/havora-users"
    for p in (tmp_path / "lib", tmp_path / "lib/private", d, d / "anna.json"):
        os.chown(p, ATTACKER, ATTACKER)
    victim = tmp_path / "shadow"
    victim.write_text(json.dumps({"created": True, "pwdLastSet": "100"}))
    os.chmod(victim, 0o644)
    return d, victim


def victim_intact(victim):
    st = victim.stat()
    return (json.loads(victim.read_text()) == {"created": True, "pwdLastSet": "100"}
            and (st.st_uid, st.st_mode & 0o777) == (0, 0o644))


@needs_root
def test_must_change_state_owner_kept(tmp_path, monkeypatch):
    d, _ = attacked_state(tmp_path, monkeypatch, {"created": True, "pwdLastSet": "100"})
    assert tool.must_change("anna", run=FakeDC(anna={"pwdLastSet": "100"}), acl_run=no_acl, out=io.StringIO()) == 0
    st = (d / "anna.json").stat()
    assert (st.st_uid, st.st_mode & 0o777) == (ATTACKER, 0o600)
    assert json.loads((d / "anna.json").read_text())["pwdLastSet"] == "0"
    assert sorted(p.name for p in d.iterdir()) == ["anna.json"]


@needs_root
def test_must_change_tmp_symlink(tmp_path, monkeypatch):
    """Temp-Datei mit festem Namen als Symlink auf eine Datei von root: wird nicht beschrieben, nicht gechownt."""
    d, victim = attacked_state(tmp_path, monkeypatch, {"created": True, "pwdLastSet": "100"})
    (d / ".anna.json.neu").symlink_to(victim)
    assert tool.must_change("anna", run=FakeDC(anna={"pwdLastSet": "100"}), acl_run=no_acl, out=io.StringIO()) == 0
    assert victim_intact(victim)
    assert json.loads((d / "anna.json").read_text())["pwdLastSet"] == "0"


@needs_root
def test_must_change_state_symlink(tmp_path, monkeypatch):
    """Stand als Symlink auf eine Datei von root: nicht gelesen, nicht ersetzt."""
    d, victim = attacked_state(tmp_path, monkeypatch, {"created": True, "pwdLastSet": "100"})
    (d / "anna.json").unlink()
    (d / "anna.json").symlink_to(victim)
    assert tool.load_state("anna") is None
    assert tool.must_change("anna", run=FakeDC(anna={"pwdLastSet": "100"}), acl_run=no_acl, out=io.StringIO()) == 0
    assert victim_intact(victim) and (d / "anna.json").is_symlink()


@needs_root
def test_must_change_state_hardlink(tmp_path, monkeypatch):
    """Stand als harter Link auf eine Datei von root: ersetzt, die Datei von root bleibt."""
    d, victim = attacked_state(tmp_path, monkeypatch, {"created": True, "pwdLastSet": "100"})
    (d / "anna.json").unlink()
    os.link(victim, d / "anna.json")
    assert tool.must_change("anna", run=FakeDC(anna={"pwdLastSet": "100"}), acl_run=no_acl, out=io.StringIO()) == 0
    assert victim_intact(victim)
    assert json.loads((d / "anna.json").read_text())["pwdLastSet"] == "0"


def test_users_and_groups_in_rendered_ous():
    """ADR 0052: neue Nutzer und Gruppen in userou/groupou (ohne Domänenteil); fehlt die OU, Standardcontainer."""
    ad = FakeAD()
    ad.ou_exists = lambda ou: ou == "OU=Users,OU=Havora"
    data = {"userou": "OU=Users,OU=Havora,DC=ad,DC=muster,DC=de", "groupou": "OU=Groups,OU=Havora,DC=ad,DC=muster,DC=de"}
    userou, groupou = users.target_ous(ad, data)
    assert (userou, groupou) == ("OU=Users,OU=Havora", None)
    users.sync(ad, [anna()], userou, groupou)
    assert ("create", "anna", "OU=Users,OU=Havora") in ad.calls
    assert ("group", "Buchhaltung") in ad.calls
    ad.ou_exists = lambda ou: True
    assert users.target_ous(ad, data)[1] == "OU=Groups,OU=Havora"
    assert users.target_ous(ad, {}) == (None, None)


def test_fresh_install_uses_tree_before_core_renders_it():
    """Ticket identity#100: Erster apply einer frischen Installation, core rendert noch CN=Users, der Baum
    OU=Havora steht aber schon (scripts/directory tree): Nutzer und Gruppen gleich dorthin."""
    ad = FakeAD()
    ad.ou_exists = lambda ou: True
    marked = {"havora:users": "OU=Users,OU=Havora", "havora:groups": "OU=Groups,OU=Havora"}
    ad.marked_ou = marked.get
    data = {"userou": "CN=Users,DC=ad,DC=muster,DC=de", "groupou": "CN=Users,DC=ad,DC=muster,DC=de"}
    assert users.target_ous(ad, data) == ("OU=Users,OU=Havora", "OU=Groups,OU=Havora")
    # Vom Kunden umbenannte OU: über das Kennzeichen
    marked["havora:users"] = "OU=Mitarbeiter,OU=Havora"
    assert users.target_ous(ad, data)[0] == "OU=Mitarbeiter,OU=Havora"
    # Ohne Baum: gerenderte OU
    ad.marked_ou = lambda marker: None
    assert users.target_ous(ad, data) == ("CN=Users", "CN=Users")
