"""scripts/mfa-guard: zweiter Faktor wird bei neu angelegtem bzw. gelöschtem AD-Konto zurückgesetzt."""
import configparser
import importlib.machinery
import importlib.util
import json
import sqlite3
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
loader = importlib.machinery.SourceFileLoader("mfa_guard", str(ROOT / "module" / "scripts" / "mfa-guard"))
spec = importlib.util.spec_from_loader("mfa_guard", loader)
guard = importlib.util.module_from_spec(spec)
loader.exec_module(guard)


class Fake:
    """AD (ldbsearch) und Authelia (storage user … delete) mit einer SQLite-Datenbank wie Authelia."""

    def __init__(self, db):
        self.users = {"Anna": "20261031100000.0Z", "bert": "20261031100001.0Z"}
        self.calls = []
        self.commands = []
        self.db = db
        self.down = False      # Authelia startet gerade neu: podman exec scheitert
        con = sqlite3.connect(db)
        con.execute("CREATE TABLE totp_configurations (username TEXT, created_at TEXT, last_used_at TEXT)")
        con.execute("CREATE TABLE webauthn_credentials (username TEXT)")
        con.commit()
        con.close()

    def add(self, name, totp=True, webauthn=0):
        con = sqlite3.connect(self.db)
        if totp:
            con.execute("INSERT INTO totp_configurations VALUES (?, '2026', NULL)", (name,))
        for _ in range(webauthn):
            con.execute("INSERT INTO webauthn_credentials VALUES (?)", (name,))
        con.commit()
        con.close()

    def __call__(self, cmd, **kw):
        if "ldbsearch" in cmd:
            out = "".join(f"# record\ndn: CN={n},CN=Users\nsAMAccountName: {n}\nwhenCreated: {c}\n\n"
                          for n, c in self.users.items())
            return subprocess.CompletedProcess(cmd, 0, out, "")
        self.commands.append(cmd)
        args = cmd[cmd.index("authelia") + 1:-2]
        self.calls.append(args)
        if self.down:
            return subprocess.CompletedProcess(cmd, 125, "", "Error: container state improper")
        table = "totp_configurations" if args[2] == "totp" else "webauthn_credentials"
        con = sqlite3.connect(self.db)
        n = con.execute(f"DELETE FROM {table} WHERE lower(username) = ?", (args[4].lower(),)).rowcount
        con.commit()
        con.close()
        # Ohne Gerät meldet Authelia einen Fehler
        return subprocess.CompletedProcess(cmd, 0 if n else 1, "", "" if n else "Error: no such device")


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(guard, "STATE", tmp_path / "s.json")
    sam = tmp_path / "sam.ldb"
    sam.write_text("")
    monkeypatch.setattr(guard, "HOST_SAM", sam)
    monkeypatch.setattr(guard, "DB", tmp_path / "db.sqlite3")
    return Fake(tmp_path / "db.sqlite3")


def test_first_run_only_records(tmp_path, env):
    fake = env
    assert guard.guard(fake) == ([], []) and fake.calls == []
    assert json.loads((tmp_path / "s.json").read_text()) == {"anna": "20261031100000.0Z", "bert": "20261031100001.0Z"}


def test_recreated_and_deleted_reset(tmp_path, env):
    fake = env
    guard.guard(fake)
    fake.add("bert", webauthn=2)
    fake.add("anna")
    fake.users["bert"] = "20261031120000.0Z"   # gleichnamig neu angelegt
    del fake.users["Anna"]                    # gelöscht
    changed, failed = guard.guard(fake)
    assert [n for n, _ in changed] == ["anna", "bert"] and failed == []
    assert ["storage", "user", "totp", "delete", "bert"] in fake.calls
    assert ["storage", "user", "webauthn", "delete", "bert", "--all"] in fake.calls
    assert len(fake.calls) == 4
    assert guard.factors("bert") == (False, 0) and guard.factors("anna") == (False, 0)
    # Danach Ruhe
    fake.calls.clear()
    assert guard.guard(fake) == ([], []) and fake.calls == []


def test_nothing_to_delete_counts_as_reset(tmp_path, env):
    """Ohne Gerät meldet Authelia einen Fehler; die Datenbank zeigt: nichts mehr da."""
    fake = env
    guard.guard(fake)
    fake.users["bert"] = "20261031120000.0Z"
    assert guard.guard(fake) == ([("bert", "AD-Konto neu angelegt (whenCreated 20261031100001.0Z → "
                                         "20261031120000.0Z)")], [])
    assert json.loads((tmp_path / "s.json").read_text())["bert"] == "20261031120000.0Z"


def test_failed_reset_is_retried(tmp_path, env, capsys):
    """Ticket identity#102: Scheitert das Löschen (Authelia startet neu), bleibt der alte Stand gemerkt;
    bis 0.62.0 galt es als „nichts zu löschen“ und das neue Konto hätte den alten Faktor geerbt."""
    fake = env
    guard.guard(fake)
    fake.add("bert", webauthn=1)
    fake.users["bert"] = "20261031120000.0Z"
    fake.down = True
    changed, failed = guard.guard(fake)
    assert failed == ["bert"] and guard.factors("bert") == (True, 1)
    assert json.loads((tmp_path / "s.json").read_text())["bert"] == "20261031100001.0Z"
    assert "FEHLER bert" in capsys.readouterr().out
    # Nächster Lauf: Authelia wieder da, Zurücksetzen gelingt, danach Ruhe
    fake.down = False
    changed, failed = guard.guard(fake)
    assert [n for n, _ in changed] == ["bert"] and failed == [] and guard.factors("bert") == (False, 0)
    assert json.loads((tmp_path / "s.json").read_text())["bert"] == "20261031120000.0Z"
    assert guard.guard(fake) == ([], [])


def test_main_fails_when_reset_failed(monkeypatch, capsys):
    monkeypatch.setattr(guard, "guard", lambda dry=False: ([("bert", "x"), ("anna", "y")], ["bert"]))
    assert guard.main([]) == 1
    assert "1 zurückgesetzt, 1 gescheitert (bert)" in capsys.readouterr().out


def test_reset_fails_without_database(tmp_path, env):
    fake = env
    guard.guard(fake)
    fake.users["bert"] = "20261031120000.0Z"
    (tmp_path / "db.sqlite3").unlink()
    fake.down = True
    assert guard.guard(fake)[1] == ["bert"]
    assert not (tmp_path / "db.sqlite3").exists()
    assert json.loads((tmp_path / "s.json").read_text())["bert"] == "20261031100001.0Z"


def test_dry_run_changes_nothing(tmp_path, env):
    fake = env
    guard.guard(fake)
    fake.users["bert"] = "20261031120000.0Z"
    changed, failed = guard.guard(fake, dry=True)
    assert [n for n, _ in changed] == ["bert"] and failed == [] and fake.calls == []
    assert json.loads((tmp_path / "s.json").read_text())["bert"] == "20261031100001.0Z"


def test_not_provisioned(tmp_path, env, capsys):
    """Vor der Provisionierung (keine sam.ldb): Meldung, Exit 0, kein Stand."""
    (tmp_path / "sam.ldb").unlink()
    assert guard.main([]) == 0
    assert "noch nicht provisioniert" in capsys.readouterr().out
    assert env.calls == [] and not (tmp_path / "s.json").exists()


def test_authelia_run_collects_unit(tmp_path, env):
    """Ticket identity#102: ein gescheiterter systemd-run bleibt nicht als failed bei hv-identity liegen."""
    fake = env
    guard.guard(fake)
    fake.users["bert"] = "20261031120000.0Z"
    guard.guard(fake)
    assert fake.commands and all(c[:2] == ["systemd-run", "--quiet"] and "--collect" in c and "--wait" in c
                                 for c in fake.commands)


def test_empty_directory_changes_nothing(tmp_path, env):
    fake = env
    guard.guard(fake)
    fake.users = {}
    try:
        guard.guard(fake)
    except RuntimeError as e:
        assert "keine Nutzerkonten" in str(e)
    assert fake.calls == []


def test_record_and_status(tmp_path):
    path = tmp_path / "r.json"
    assert guard.status(path=path).startswith('3 "Identity_Zweitfaktor" - noch kein Lauf')
    guard.record({"SERVICE_RESULT": "success", "EXIT_CODE": "exited", "EXIT_STATUS": "0"}, lambda: 1000, path)
    assert guard.status(lambda: 1100, path).startswith('0 "Identity_Zweitfaktor" - zweiter Faktor geprüft')
    # Timer steht: WARN
    assert guard.status(lambda: 1000 + 2 * 3600, path).startswith("1 ")
    # Scheitert: WARN, seit dem ersten Fehlschlag gezählt, nach einer Stunde CRIT
    guard.record({"SERVICE_RESULT": "exit-code", "EXIT_CODE": "exited", "EXIT_STATUS": "1"}, lambda: 2000, path)
    guard.record({"SERVICE_RESULT": "exit-code", "EXIT_CODE": "exited", "EXIT_STATUS": "1"}, lambda: 4000, path)
    data = json.loads(path.read_text())
    assert data["error_since"] == 2000 and data["last_ok"] == 1000 and not data["ok"]
    line = guard.status(lambda: 4100, path)
    assert line.startswith("1 ") and "exit-code (exited 1)" in line and "zuletzt erfolgreich" in line
    assert guard.status(lambda: 2000 + 3600, path).startswith("2 ")
    # Wieder erfolgreich: OK, Fehler vergessen
    guard.record({"SERVICE_RESULT": "success"}, lambda: 6000, path)
    assert guard.status(lambda: 6000, path).startswith("0 ") and "error_since" not in json.loads(path.read_text())
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    # Noch nie erfolgreich
    path.unlink()
    guard.record({"SERVICE_RESULT": "exit-code", "EXIT_CODE": "exited", "EXIT_STATUS": "1"}, lambda: 100, path)
    assert "noch nie erfolgreich" in guard.status(lambda: 200, path)
    path.write_text("kaputt")
    assert guard.status(path=path).startswith("3 ") and "unlesbar" in guard.status(path=path)


def test_unit_retries_without_start_limit():
    """Ticket identity#102: nach dem ersten apply nie failed; Wiederholung mit Rückzug, Ausgang für status."""
    unit = configparser.ConfigParser(strict=False, interpolation=None)
    unit.optionxform = str
    unit.read_string((ROOT / "debian" / "havora-identity.havora-identity-mfa-guard.service").read_text())
    svc = unit["Service"]
    assert unit["Unit"]["StartLimitIntervalSec"] == "0"
    assert svc["Restart"] == "on-failure" and svc["RestartSec"] == "30s" and svc["RestartSteps"] == "4"
    assert svc["RestartMaxDelaySec"] == "5min"
    assert svc["ExecStopPost"] == "-/usr/share/havora/modules/identity/scripts/mfa-guard record"
    text = (ROOT / "debian" / "havora-identity.havora-identity-mfa-guard.service").read_text()
    # mfa-guard selbst ohne „-“: sein Fehlschlag darf nicht verschluckt werden
    assert "ExecStart=/usr/share/havora/modules/identity/scripts/mfa-guard\n" in text
    meta = __import__("yaml").safe_load((ROOT / "module" / "module.yaml").read_text())
    assert {"run": "scripts/mfa-guard-status"} in meta["status_checks"]
    assert (ROOT / "module/scripts/mfa-guard-status").stat().st_mode & 0o111


def test_directory_unit_retries_without_start_limit():
    unit = configparser.ConfigParser(strict=False, interpolation=None)
    unit.optionxform = str
    unit.read_string((ROOT / "debian" / "havora-identity.havora-identity-directory.service").read_text())
    assert unit["Unit"]["StartLimitIntervalSec"] == "0"
    assert unit["Service"]["Restart"] == "on-failure" and unit["Service"]["RestartMaxDelaySec"] == "15min"
