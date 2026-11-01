"""scripts/users (Nutzer der Antwortdatei im AD) und havora-identity credentials."""
import importlib.machinery
import importlib.util
import io
import json
import subprocess
from pathlib import Path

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

    def create(self, user, password):
        self.calls.append(("create", user["username"]))
        self.accounts[user["username"]] = {"givenName": user["given_name"], "sn": user["surname"],
                                           "displayName": f"{user['given_name']} {user['surname']}",
                                           "mail": user["email"], "pwdLastSet": "100", "password": password}

    def set(self, dn, attr, value):
        self.calls.append(("set", dn, attr))
        self.accounts[dn[3:].split(",")[0]][attr] = value

    def group_exists(self, group):
        return group.lower() in self.groups

    def create_group(self, group):
        self.calls.append(("group", group))
        self.groups[group.lower()] = set()

    def add_member(self, group, name):
        self.calls.append(("member", group, name))
        self.groups[group.lower()].add(name)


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
