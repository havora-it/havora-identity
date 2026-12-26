"""module/bin/offboard: hooks.offboard von havora-identity (ADR 0034, Entscheidung Thorsten 2026-11-08 C).

identity liefert in der Phase plan die Kontodaten ({"user": …}, {"successor": …})
und sperrt bzw. löscht das AD-Konto. samba-tool, ldbsearch und Authelia ersetzt.
"""
import importlib.machinery
import importlib.util
import io
import json
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
BASE = "DC=ad,DC=muster,DC=de"


def user(name, display, groups=(), disabled=False, ou="CN=Users", mail=None, aliases=()):
    return {"dn": [f"CN={display},{ou},{BASE}"], "samaccountname": [name], "whencreated": ["20261101093000.0Z"],
            "objectsid": ["S-1-5-21-1-1105"], "mail": [mail or f"{name}@muster.de"],
            "proxyaddresses": [f"SMTP:{mail or name + '@muster.de'}"] + [f"smtp:{a}" for a in aliases],
            "displayname": [display], "useraccountcontrol": ["514" if disabled else "512"],
            "memberof": [f"CN={g},CN=Users,{BASE}" for g in groups]}


class FakeAD:
    def __init__(self):
        self.users = {"ben.beispiel": user("ben.beispiel", "Ben Beispiel", ["Buchhaltung", "Domain Admins"],
                                           aliases=["b.beispiel@muster.de"]),
                      "anna.muster": user("anna.muster", "Anna Muster", ["Domain Admins"]),
                      "havora-adressbuch": user("havora-adressbuch", "Adressbuch", ou="OU=Havora-System"),
                      "carl": user("carl", "Carl", ["Domain Admins"])}
        self.calls = []

    def ldb(self, ldap_filter, attrs):
        if ldap_filter.startswith("(&(objectClass=user)(sAMAccountName="):
            name = ldap_filter.split("sAMAccountName=")[1].split(")")[0]
            return [self.users[name]] if name in self.users else []
        if ldap_filter.startswith("(&(objectClass=group)(member="):
            dn = ldap_filter.split("(member=")[1][:-2]
            entry = next(u for u in self.users.values() if u["dn"][0] == dn)
            return [{"samaccountname": [g.split(",")[0][3:]]} for g in entry["memberof"]]
        if "memberOf" in ldap_filter and "Domain Admins" in ldap_filter:
            return [u for u in self.users.values() if any("Domain Admins" in g for g in u["memberof"])
                    and u["useraccountcontrol"] == ["512"]]
        raise AssertionError(ldap_filter)

    def samba(self, *args, data=None):
        self.calls.append(args)
        if args[1:3] == ("user", "disable"):
            self.users[args[3]]["useraccountcontrol"] = ["514"]
        if args[1:3] == ("user", "enable"):
            self.users[args[3]]["useraccountcontrol"] = ["512"]
        if args[1:3] == ("user", "setpassword"):
            # wie Samba 4.24: samdb.setpassword() löscht das Bit ACCOUNTDISABLE
            # (514 -> 512), belegt mit uebergaben/offboarding/probe/uac-probe.sh
            self.users[args[3]]["useraccountcontrol"] = ["512"]
        if args[1:3] == ("group", "removemembers"):
            u = self.users[args[4]]
            u["memberof"] = [g for g in u["memberof"] if not g.startswith(f"CN={args[3]},")]
        if args[1:3] == ("group", "addmembers"):
            self.users[args[4]]["memberof"].append(f"CN={args[3]},CN=Users,{BASE}")
        if args[1:3] == ("user", "delete"):
            del self.users[args[3]]
        return subprocess.CompletedProcess(args, 0, "", "")


@pytest.fixture
def world(monkeypatch, tmp_path):
    loader = importlib.machinery.SourceFileLoader("offboard_identity", str(ROOT / "module/bin/offboard"))
    spec = importlib.util.spec_from_loader("offboard_identity", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    ad = FakeAD()
    authelia = []
    monkeypatch.setattr(mod, "ldb", ad.ldb)
    monkeypatch.setattr(mod, "samba", ad.samba)
    monkeypatch.setattr(mod, "running", lambda: True)
    monkeypatch.setattr(mod, "authelia", lambda *a: authelia.append(a) or (0, ""))
    monkeypatch.setattr(mod, "revoke_tokens", lambda: authelia.append(("token-guard",)) or True)
    monkeypatch.setattr(mod, "end_sessions", lambda name: authelia.append(("session-end", name)) or 2)
    monkeypatch.setattr(mod, "STATE", tmp_path / "offboard")
    return mod, ad, authelia, tmp_path


def run(mod, phase, name="ben.beispiel", successor=None, dry_run=False):
    data = {"case": "ben.beispiel-20261101093000", "user": {"username": name},
            "successor": {"username": successor} if successor else None, "options": {}}
    out = io.StringIO()
    rc = mod.main(phase, data, dry_run=dry_run, out=out)
    return rc, [json.loads(line) for line in out.getvalue().splitlines()]


def test_contract():
    meta = yaml.safe_load((ROOT / "module/module.yaml").read_text())
    assert meta["hooks"]["offboard"] == "bin/offboard"
    assert meta["offboard"]["phases"] == ["lock", "delete", "undo"]
    assert meta["offboard"]["data"]
    assert (ROOT / "module/bin/offboard").stat().st_mode & 0o111


def test_plan_delivers_account_data(world):
    """Entscheidung C: Kontodaten aus identity (whenCreated, SID, Adressen), nichts geändert."""
    mod, ad, authelia, _ = world
    rc, lines = run(mod, "plan", successor="anna.muster")
    assert rc == 0
    assert lines[0] == {"user": {"username": "ben.beispiel", "when_created": "20261101093000.0Z",
                                 "sid": "S-1-5-21-1-1105", "email": "ben.beispiel@muster.de",
                                 "aliases": ["b.beispiel@muster.de"], "display_name": "Ben Beispiel"}}
    assert lines[1]["successor"]["email"] == "anna.muster@muster.de"
    steps = {s["step"]: s for s in lines[2:]}
    assert steps["gruppen"] == {"step": "gruppen", "result": "planned", "count": 2,
                                "detail": "alle außer Domain Users entziehen (Sicherung im Fall)"}
    assert all(s["result"] == "planned" for s in lines[2:])
    assert ad.calls == [] and authelia == []


@pytest.mark.parametrize("name,successor,why", [
    ("niemand", None, "nicht im AD"),
    ("havora-adressbuch", None, "Dienstkonto"),
    ("ben.beispiel", "niemand", "Nachfolger niemand nicht im AD"),
])
def test_plan_refusals(world, name, successor, why):
    mod, *_ = world
    rc, lines = run(mod, "plan", name=name, successor=successor)
    assert rc == 0 and any(s.get("result") == "failed" and why in s["detail"] for s in lines)


def test_plan_last_admin(world):
    mod, ad, *_ = world
    for other in ("anna.muster", "carl"):
        ad.users[other]["useraccountcontrol"] = ["514"]
    rc, lines = run(mod, "plan")
    assert any(s.get("result") == "failed" and "letzte aktive Admin" in s["detail"] for s in lines)


def test_plan_disabled_successor_refused(world):
    mod, ad, *_ = world
    ad.users["anna.muster"]["useraccountcontrol"] = ["514"]
    rc, lines = run(mod, "plan", successor="anna.muster")
    assert any(s.get("result") == "failed" and "gesperrt" in s["detail"] for s in lines)


def test_lock_undo_delete(world):
    mod, ad, authelia, tmp = world
    rc, steps = run(mod, "lock")
    assert rc == 0 and all(s["result"] == "done" for s in steps)
    ben = ad.users["ben.beispiel"]
    assert ben["useraccountcontrol"] == ["514"] and ben["memberof"] == []
    # Zufallspasswort über stdin, nie als Argument
    assert any(c[1:3] == ("user", "setpassword") and len(c) == 4 for c in ad.calls)
    # Authelia: Tokens widerrufen, zweiter Faktor gelöscht
    assert ("token-guard",) in authelia
    assert ("storage", "user", "totp", "delete", "ben.beispiel") in authelia
    # identity#113: Sitzungen sofort beenden, nach dem Sperren und den Tokens
    assert authelia[-1] == ("session-end", "ben.beispiel")
    assert {"step": "sitzungen", "result": "done", "detail": "Anmeldungen bei Authelia beendet",
            "count": 2} in steps
    saved = json.loads((tmp / "offboard" / "ben.beispiel-20261101093000.json").read_text())
    assert saved["groups"] == ["Buchhaltung", "Domain Admins"]
    assert oct((tmp / "offboard" / "ben.beispiel-20261101093000.json").stat().st_mode & 0o777) == "0o600"
    # zweiter Aufruf: idempotent, Sicherung der Gruppen bleibt
    rc, _ = run(mod, "lock")
    assert rc == 0
    assert json.loads((tmp / "offboard" / "ben.beispiel-20261101093000.json").read_text())["groups"] == \
        ["Buchhaltung", "Domain Admins"]
    rc, steps = run(mod, "undo")
    assert rc == 0 and ben["useraccountcontrol"] == ["512"]
    assert sorted(g.split(",")[0][3:] for g in ben["memberof"]) == ["Buchhaltung", "Domain Admins"]
    run(mod, "lock")
    rc, steps = run(mod, "delete")
    assert rc == 0 and "ben.beispiel" not in ad.users
    assert not (tmp / "offboard" / "ben.beispiel-20261101093000.json").exists()
    rc, steps = run(mod, "delete")
    assert rc == 0 and steps[0]["result"] == "skipped"


def test_lock_sets_password_before_disable(world):
    # E2E lauf3: Konto nach dem Offboarding mit UAC 512, weil setpassword
    # nach disable das Konto wieder freigab. Reihenfolge festhalten.
    mod, ad, authelia, tmp = world
    rc, _ = run(mod, "lock")
    order = [c[1:3] for c in ad.calls if c[1:3] in (("user", "setpassword"), ("user", "disable"))]
    assert rc == 0 and order == [("user", "setpassword"), ("user", "disable")]
    assert ad.users["ben.beispiel"]["useraccountcontrol"] == ["514"]


def test_dry_run_changes_nothing(world):
    mod, ad, authelia, _ = world
    rc, steps = run(mod, "lock", dry_run=True)
    assert rc == 0 and ad.calls == [] and authelia == [] and all(s["result"] == "planned" for s in steps)


def test_lock_sessions_unreachable_does_not_block(world, monkeypatch):
    """identity#113: Valkey weg: Sitzungen enden beim LDAP-Abgleich, der Fall läuft weiter."""
    mod, ad, authelia, _ = world
    monkeypatch.setattr(mod, "end_sessions", lambda name: None)
    rc, steps = run(mod, "lock")
    assert rc == 0 and ad.users["ben.beispiel"]["useraccountcontrol"] == ["514"]
    assert {s["step"]: s["result"] for s in steps}["sitzungen"] == "skipped"


def test_end_sessions_calls_script(world, monkeypatch, tmp_path):
    """end_sessions ruft scripts/session-end mit dem Namen auf und liest die Anzahl."""
    loader = importlib.machinery.SourceFileLoader("offboard_plain", str(ROOT / "module/bin/offboard"))
    spec = importlib.util.spec_from_loader("offboard_plain", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    script = tmp_path / "session-end"
    script.write_text('#!/bin/sh\necho "{\\"ended\\": {\\"$1\\": 3}, \\"sessions\\": 5}"\n')
    script.chmod(0o755)
    monkeypatch.setattr(mod, "SCRIPTS", tmp_path)
    assert mod.end_sessions("ben.beispiel") == 3
    script.write_text("#!/bin/sh\necho kaputt >&2\nexit 1\n")
    assert mod.end_sessions("ben.beispiel") is None
    assert (ROOT / "module/scripts/session-end").stat().st_mode & 0o111


def test_dc_not_running(world, monkeypatch):
    mod, *_ = world
    monkeypatch.setattr(mod, "running", lambda: False)
    rc, _ = run(mod, "lock")
    assert rc == 75


# --- delete bei vorübergehenden Fehlern (E2E voll4: --finish „FEHLER delete
# identity“ ohne Text, in fünf Wiederholungen auf derselben VM nicht wieder
# aufgetreten) ----------------------------------------------------------------------

def fail_delete(ad, times, delete_anyway=False):
    """samba-tool user delete scheitert die ersten <times> Male (rc 1)."""
    real = ad.samba
    left = [times]

    def samba(*args, data=None):
        if args[1:3] == ("user", "delete") and left[0] > 0:
            left[0] -= 1
            ad.calls.append(args)
            if delete_anyway:
                del ad.users[args[3]]
            return subprocess.CompletedProcess(args, 1, "", "ERROR(ldb): uncaught exception - LDB_ERR_BUSY")
        return real(*args, data=data)
    return samba


def test_delete_retries_transient_failure(world, monkeypatch):
    mod, ad, _, _ = world
    monkeypatch.setattr(mod, "samba", fail_delete(ad, 1))
    monkeypatch.setattr(mod, "pause", lambda s: None)
    rc, steps = run(mod, "delete")
    assert rc == 0 and "ben.beispiel" not in ad.users
    assert steps == [{"step": "konto-löschen", "result": "done"}]


def test_delete_error_but_account_gone_is_done(world, monkeypatch):
    mod, ad, _, _ = world
    monkeypatch.setattr(mod, "samba", fail_delete(ad, 1, delete_anyway=True))
    monkeypatch.setattr(mod, "pause", lambda s: None)
    rc, steps = run(mod, "delete")
    assert rc == 0 and steps == [{"step": "konto-löschen", "result": "done"}]
    assert sum(c[1:3] == ("user", "delete") for c in ad.calls) == 1


def test_delete_persistent_failure_names_cause(world, monkeypatch, capsys):
    """Der Fehlertext gehört auf stderr: havora-core zeigt ihn in der Zeile „FEHLER delete identity: …“."""
    mod, ad, _, _ = world
    monkeypatch.setattr(mod, "samba", fail_delete(ad, 99))
    monkeypatch.setattr(mod, "pause", lambda s: None)
    rc, steps = run(mod, "delete")
    assert rc == 1 and "ben.beispiel" in ad.users
    assert steps[-1]["step"] == "konto-löschen" and steps[-1]["result"] == "failed"
    assert "LDB_ERR_BUSY" in steps[-1]["detail"]
    assert "LDB_ERR_BUSY" in capsys.readouterr().err
    assert sum(c[1:3] == ("user", "delete") for c in ad.calls) == mod.ATTEMPTS


def test_delete_dc_gone_mid_run_is_later(world, monkeypatch):
    """DC während des Löschens weg (Neustart des Containers): Exit 75, --finish holt es nach."""
    mod, ad, _, _ = world
    monkeypatch.setattr(mod, "samba", fail_delete(ad, 99))
    monkeypatch.setattr(mod, "pause", lambda s: None)
    state = iter([True])
    monkeypatch.setattr(mod, "running", lambda: next(state, False))
    rc, steps = run(mod, "delete")
    assert rc == mod.LATER and "ben.beispiel" in ad.users


def test_ldb_error_with_dc_gone_is_later(world, monkeypatch):
    mod, ad, _, _ = world
    state = iter([True])
    monkeypatch.setattr(mod, "running", lambda: next(state, False))

    def broken(*a):
        raise RuntimeError("ldbsearch: Error: container havora-identity-samba is not running")
    monkeypatch.setattr(mod, "ldb", broken)
    rc, _ = run(mod, "delete")
    assert rc == mod.LATER
