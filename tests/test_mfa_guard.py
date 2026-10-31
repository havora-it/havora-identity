"""scripts/mfa-guard: zweiter Faktor wird bei neu angelegtem bzw. gelöschtem AD-Konto zurückgesetzt."""
import importlib.machinery
import importlib.util
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
loader = importlib.machinery.SourceFileLoader("mfa_guard", str(ROOT / "module" / "scripts" / "mfa-guard"))
spec = importlib.util.spec_from_loader("mfa_guard", loader)
guard = importlib.util.module_from_spec(spec)
loader.exec_module(guard)


class Fake:
    def __init__(self):
        self.users = {"Anna": "20261031100000.0Z", "bert": "20261031100001.0Z"}
        self.calls = []

    def __call__(self, cmd, **kw):
        if "ldbsearch" in cmd:
            out = "".join(f"# record\ndn: CN={n},CN=Users\nsAMAccountName: {n}\nwhenCreated: {c}\n\n"
                          for n, c in self.users.items())
            return subprocess.CompletedProcess(cmd, 0, out, "")
        self.calls.append(cmd[cmd.index("authelia") + 1:-2])
        return subprocess.CompletedProcess(cmd, 0, "", "")


def test_first_run_only_records(tmp_path, monkeypatch):
    monkeypatch.setattr(guard, "STATE", tmp_path / "s.json")
    fake = Fake()
    assert guard.guard(fake) == [] and fake.calls == []
    assert json.loads((tmp_path / "s.json").read_text()) == {"anna": "20261031100000.0Z", "bert": "20261031100001.0Z"}


def test_recreated_and_deleted_reset(tmp_path, monkeypatch):
    monkeypatch.setattr(guard, "STATE", tmp_path / "s.json")
    fake = Fake()
    guard.guard(fake)
    fake.users["bert"] = "20261031120000.0Z"   # gleichnamig neu angelegt
    del fake.users["Anna"]                    # gelöscht
    changed = guard.guard(fake)
    assert [n for n, _ in changed] == ["anna", "bert"]
    assert ["storage", "user", "totp", "delete", "bert"] in fake.calls
    assert ["storage", "user", "webauthn", "delete", "bert", "--all"] in fake.calls
    assert len(fake.calls) == 4
    # Danach Ruhe
    fake.calls.clear()
    assert guard.guard(fake) == [] and fake.calls == []


def test_empty_directory_changes_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(guard, "STATE", tmp_path / "s.json")
    fake = Fake()
    guard.guard(fake)
    fake.users = {}
    try:
        guard.guard(fake)
    except RuntimeError as e:
        assert "keine Nutzerkonten" in str(e)
    assert fake.calls == []
