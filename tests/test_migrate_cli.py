"""havora-identity directory migrate (ADR 0052 Schritt 7): Probelauf, --apply, --undo auf dem Host."""
import importlib.machinery
import importlib.util
import io
import json
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
BASE = "DC=ad,DC=muster,DC=de"


def load():
    loader = importlib.machinery.SourceFileLoader("havora_identity_migrate", str(ROOT / "sbin" / "havora-identity"))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


tool = load()

PLAN = {
    "moves": [
        {"guid": "g1", "kind": "user", "name": "anna", "dn": f"CN=anna,CN=Users,{BASE}",
         "target": f"OU=Users,OU=Havora,{BASE}", "new_dn": f"CN=anna,OU=Users,OU=Havora,{BASE}", "notes": []},
        {"guid": "g2", "kind": "user", "name": "scanner", "dn": f"CN=scanner,CN=Users,{BASE}",
         "target": f"OU=Users,OU=Havora,{BASE}", "new_dn": f"CN=scanner,OU=Users,OU=Havora,{BASE}",
         "notes": ["Kennwort läuft nie ab"]},
        {"guid": "g3", "kind": "group", "name": "Vertrieb", "dn": f"CN=Vertrieb,CN=Users,{BASE}",
         "target": f"OU=Groups,OU=Havora,{BASE}", "new_dn": f"CN=Vertrieb,OU=Groups,OU=Havora,{BASE}",
         "notes": []},
    ],
    "stay": [{"dn": f"CN=Administrator,CN=Users,{BASE}", "name": "Administrator", "kind": "user",
              "reason": "Systemkonto (Administrator, Guest, krbtgt)"}],
    "ous": {},
}


class Container:
    """Ersatz für directory_exec: merkt sich die Befehle, antwortet je Befehl."""

    def __init__(self, plan=PLAN):
        self.plan, self.calls = plan, []

    def __call__(self, command, args=(), run=None):
        self.calls.append((command, list(args)))
        if command == "migrate-plan":
            return self.plan
        if command == "migrate-apply":
            return {**self.plan, "protocol": "20261130T120000Z.json",
                    "done": [{"guid": m["guid"], "kind": m["kind"], "name": m["name"], "old_dn": m["dn"],
                              "new_dn": m["new_dn"]} for m in self.plan["moves"]], "failed": []}
        return {"protocol": "20261130T120000Z.json", "restored": [{"name": "anna"}], "already": [], "kept": []}


def snapshot(name="update-manuell-20261130T120000Z", code=0, stderr=""):
    calls = []

    def run(args, **kw):
        calls.append(args)
        return subprocess.CompletedProcess(args, code, f"Snapshot {name}\n" if name else "", stderr)
    run.calls = calls
    return run


def units(loaded=("havora-identity-directory.service", "havora-archive-setup.service"), failing=()):
    calls = []

    def run(args, **kw):
        calls.append(args)
        if args[1] == "show":
            return subprocess.CompletedProcess(args, 0, "loaded\n" if args[-1] in loaded else "not-found\n", "")
        return subprocess.CompletedProcess(args, 1 if args[-1] in failing else 0, "", "")
    run.calls = calls
    return run


class FS:
    """Ersatz für havora.safefs (liest ohne Prüfung)."""
    SafeFsError = OSError

    @staticmethod
    def read_text(path):
        return Path(path).read_text()


# directory.json mit refresh aus module.yaml der aktiven Module (directory.refresh, havora-core >= 0.167.0)
REFRESH = [{"unit": "havora-identity-directory.service", "module": "identity"},
           {"unit": "havora-archive-setup.service", "module": "archive"},
           {"unit": "havora-helpdesk-sync.service", "module": "helpdesk"}]


def directory_json(home, refresh=REFRESH):
    data = {"layout": "havora"}
    if refresh is not None:
        data["refresh"] = refresh
    (home / "directory.json").write_text(json.dumps(data))


@pytest.fixture
def container(monkeypatch, tmp_path):
    fake = Container()
    monkeypatch.setattr(tool, "directory_exec", fake)
    monkeypatch.setattr(tool, "UPDATE_CONF", tmp_path / "update.conf")
    monkeypatch.setattr(tool, "HOME", tmp_path)
    monkeypatch.setattr(tool, "safefs", lambda: FS)
    directory_json(tmp_path)
    return fake


def test_dry_run_lists_and_changes_nothing(container):
    out, snap = io.StringIO(), snapshot()
    assert tool.migrate(snapshot_run=snap, unit_run=units(), out=out) == 0
    text = out.getvalue()
    assert container.calls == [("migrate-plan", [])] and snap.calls == []
    assert f"Nach OU=Users,OU=Havora,{BASE} (2):" in text and "anna" in text
    assert "Kennwort läuft nie ab: bindet ein Gerät damit?" in text
    assert "Bleibt (1):" in text and "Administrator" in text
    assert "Scannern" in text and "Probelauf, nichts verändert" in text


def test_dry_run_json(container):
    out = io.StringIO()
    assert tool.migrate(as_json=True, out=out) == 0
    assert len(json.loads(out.getvalue())["moves"]) == 3


def test_apply_needs_confirmation_without_terminal(container):
    snap = snapshot()
    stdin = io.StringIO()
    assert tool.migrate(apply=True, snapshot_run=snap, unit_run=units(), out=io.StringIO(), stdin=stdin) == 1
    assert snap.calls == [] and [c[0] for c in container.calls] == ["migrate-plan"]


def test_apply_snapshot_then_move_then_refresh(container):
    out, snap, unit = io.StringIO(), snapshot(), units()
    assert tool.migrate(apply=True, yes=True, snapshot_run=snap, unit_run=unit, out=out) == 0
    assert snap.calls == [[tool.HAVORA, "snapshot", "manuell"]]
    assert [c[0] for c in container.calls] == ["migrate-plan", "migrate-apply"]
    started = [c[-1] for c in unit.calls if c[1] == "restart"]
    assert started == ["havora-identity-directory.service", "havora-archive-setup.service"]
    text = out.getvalue()
    assert "Snapshot update-manuell-20261130T120000Z" in text and "3 Objekt(e) umgezogen, 0 Fehler" in text
    assert "havora-migrate/20261130T120000Z.json" in text


def test_apply_aborts_without_snapshot_on_zfs(container, capsys):
    snap = snapshot(name=None, code=1, stderr="zfs: pool voll")
    assert tool.migrate(apply=True, yes=True, snapshot_run=snap, unit_run=units(), out=io.StringIO()) == 1
    assert [c[0] for c in container.calls] == ["migrate-plan"]
    assert "Snapshot gescheitert, nichts verändert: zfs: pool voll" in capsys.readouterr().err


def test_apply_hypervisor_without_hook_uses_ldif(container, tmp_path):
    (tmp_path / "update.conf").write_text("POOL=rpool\nSTORAGE=hypervisor\n")
    out = io.StringIO()
    snap = snapshot(name=None, stderr="WARNUNG: kein Snapshot-Hook")
    assert tool.migrate(apply=True, yes=True, snapshot_run=snap, unit_run=units(), out=out) == 0
    assert "Sicherung ist das LDIF" in out.getvalue()
    assert [c[0] for c in container.calls] == ["migrate-plan", "migrate-apply"]


def test_apply_nothing_to_do(monkeypatch):
    fake = Container({"moves": [], "stay": [], "ous": {}})
    monkeypatch.setattr(tool, "directory_exec", fake)
    out, snap = io.StringIO(), snapshot()
    assert tool.migrate(apply=True, yes=True, snapshot_run=snap, unit_run=units(), out=out) == 0
    assert snap.calls == [] and "Nichts umzuziehen" in out.getvalue()


def test_undo_with_stamp_and_failed_unit(container):
    out, unit = io.StringIO(), units(failing=("havora-archive-setup.service",))
    rc = tool.migrate(undo=True, stamp="20261130T120000Z", snapshot_run=snapshot(), unit_run=unit, out=out)
    assert rc == 1    # Abgleich gescheitert
    assert container.calls == [("migrate-undo", ["20261130T120000Z"])]
    assert "1 zurückgestellt" in out.getvalue() and "FEHLER (systemctl status havora-archive-setup" in out.getvalue()


def test_refresh_only_declared_and_loaded_units(container, tmp_path):
    directory_json(tmp_path, [{"unit": "havora-mail-addressbook.service", "module": "mail"},
                              {"unit": "havora-dms-sync.service", "module": "dms"}])
    unit = units(loaded=("havora-mail-addressbook.service", "havora-dms-sync.service",
                         "havora-archive-setup.service"))
    assert tool.migrate(apply=True, yes=True, snapshot_run=snapshot(), unit_run=unit, out=io.StringIO()) == 0
    # archive ist geladen, aber nicht deklariert (Modul nicht aktiv): bleibt
    assert [c[-1] for c in unit.calls if c[1] == "restart"] == ["havora-mail-addressbook.service",
                                                                "havora-dms-sync.service"]


def test_refresh_undo_restarts_declared(container):
    unit = units()
    assert tool.migrate(undo=True, snapshot_run=snapshot(), unit_run=unit, out=io.StringIO()) == 0
    assert [c[-1] for c in unit.calls if c[1] == "restart"] == ["havora-identity-directory.service",
                                                                "havora-archive-setup.service"]
    # helpdesk ist nicht geladen: nur geprüft
    assert ["systemctl", "show", "-P", "LoadState", "havora-helpdesk-sync.service"] in unit.calls


@pytest.mark.parametrize("content", [None, "kaputt", '{"layout": "havora", "refresh": {"x": 1}}'])
def test_refresh_without_list_hints(container, tmp_path, content):
    if content is None:
        directory_json(tmp_path, refresh=None)
    else:
        (tmp_path / "directory.json").write_text(content)
    out, unit = io.StringIO(), units()
    assert tool.migrate(apply=True, yes=True, snapshot_run=snapshot(), unit_run=unit, out=out) == 0
    assert not [c for c in unit.calls if c[1] in ("show", "restart")]
    assert "nennt keine Abgleiche (havora apply" in out.getvalue()


def test_main_parses_directory_migrate(monkeypatch):
    seen = {}
    monkeypatch.setattr(tool.os, "geteuid", lambda: 0)
    monkeypatch.setattr(tool, "migrate", lambda **kw: seen.update(kw) or 0)
    assert tool.main(["directory", "migrate", "--undo"]) == 0
    assert seen["undo"] is True and seen["stamp"] is None and seen["apply"] is False
    assert tool.main(["directory", "migrate", "--apply", "--yes"]) == 0
    assert seen["apply"] is True and seen["yes"] is True and seen["undo"] is False
    with pytest.raises(SystemExit):
        tool.main(["directory", "migrate", "--apply", "--undo"])


def test_directory_exec_passes_script_and_config(monkeypatch, tmp_path):
    (tmp_path / "directory.json").write_text('{"layout": "havora"}')
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    (scripts / "directory").write_text("print('skript')\n")
    monkeypatch.setattr(tool, "HOME", tmp_path)
    monkeypatch.setattr(tool, "SCRIPTS", scripts)
    monkeypatch.setattr(tool, "safefs", lambda: FS)
    import pwd
    monkeypatch.setattr(pwd, "getpwnam", lambda name: type("P", (), {"pw_uid": 990})())
    seen = {}

    def run(args, **kw):
        seen.update(args=args, **kw)
        return subprocess.CompletedProcess(args, 0, 'log\n{"moves": []}\n', "")
    assert tool.directory_exec("migrate-plan", run=run) == {"moves": []}
    assert seen["input"] == "print('skript')\n" and seen["cwd"] == "/"
    assert seen["args"][:3] == ["runuser", "-u", "hv-identity"]
    assert 'HAVORA_DIRECTORY_CONFIG={"layout": "havora"}' in seen["args"]
    assert seen["args"][-4:] == ["havora-identity-samba", "python3", "-", "migrate-plan"]

    def failing(args, **kw):
        return subprocess.CompletedProcess(args, 1, '{"error": "Baum fehlt"}\n', "")
    with pytest.raises(tool.MigrateError, match="Baum fehlt"):
        tool.directory_exec("migrate-plan", run=failing)
