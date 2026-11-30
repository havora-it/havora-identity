"""scripts/directory (ADR 0052): OU-Baum OU=Havora, Umzug von Havora-System,
Umleitung der Standardcontainer, AD-Gruppen der Module und Startmitglieder."""
import importlib.machinery
import importlib.util
import json
import re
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


directory = load("directory", "module/scripts/directory")

BASE = "DC=ad,DC=muster,DC=de"
USERS_WK = f"B:32:{directory.WELL_KNOWN['users']}:CN=Users,{BASE}"
COMPUTERS_WK = f"B:32:{directory.WELL_KNOWN['computers']}:CN=Computers,{BASE}"


def tree():
    """Wie havora.directory.tree (havora-core 0.165.0)."""
    paths = {"base": "OU=Havora", "users": "OU=Users,OU=Havora", "groups": "OU=Groups,OU=Havora",
             "computers": "OU=Computers,OU=Havora", "system": "OU=System,OU=Havora",
             "service_accounts": "OU=Service Accounts,OU=System,OU=Havora",
             "system_groups": "OU=Groups,OU=System,OU=Havora", "reserved": "OU=Reserved,OU=System,OU=Havora",
             "servers": "OU=Servers,OU=System,OU=Havora"}
    result = []
    for role in sorted(paths, key=lambda r: paths[r].count(",")):
        dn = f"{paths[role]},{BASE}"
        rdn, parent = dn.split(",", 1)
        result.append({"role": role, "dn": dn, "name": rdn[3:], "parent": parent, "marker": f"havora:{role}",
                       "protected": role in ("base", "system")})
    return result


LEGACY_OUS = {"users": f"CN=Users,{BASE}", "groups": f"CN=Users,{BASE}", "computers": f"CN=Computers,{BASE}",
              "system": f"OU=Havora-System,{BASE}", "service_accounts": f"OU=Havora-System,{BASE}",
              "system_groups": f"CN=Users,{BASE}", "reserved": f"OU=Havora-System,{BASE}",
              "servers": f"OU=Server,OU=Havora-System,{BASE}"}
GROUPS = [
    {"name": "havora-books-owners", "module": "books", "modules": ["books"], "kind": "access", "role": "groups",
     "description": "Havora: Inhaber in der Buchhaltung (havora-books)", "initial_members": "admins",
     "marker": "havora:books"},
    {"name": "havora-chat-users", "module": "chat", "modules": ["chat"], "kind": "access", "role": "groups",
     "description": "Havora: Chat", "initial_members": "all_users", "marker": "havora:chat"},
    {"name": "havora-chat-bots", "module": "chat", "modules": ["chat"], "kind": "technical",
     "role": "system_groups", "description": "Havora: Bots", "initial_members": "none", "marker": "havora:chat"},
]


def config(layout="legacy", **kw):
    ous = LEGACY_OUS if layout == "legacy" else {n["role"]: n["dn"] for n in tree()}
    return {"layout": layout, "mode": "dc", "redirect_defaults": True, "base_dn": BASE, "tree": tree(),
            "ous": ous, "service_group": "havora-service-accounts", "groups": GROUPS, "admins": ["anna"],
            "all_users": ["anna", "ben"], **kw}


RESERVED = {"accounts": [{"name": "havora-admin", "module": "mail", "kind": "lokal"},
                         {"name": "havora-adressbuch", "module": "mail", "kind": "ad"}]}


# --- sam.ldb im Speicher -------------------------------------------------------

def parse_filter(text):
    """Kleiner LDAP-Filter: (&…) (|…) (!…) (attr=wert) mit * am Ende bzw. =* ."""
    pos = 0

    def node():
        nonlocal pos
        assert text[pos] == "("
        pos += 1
        if text[pos] in "&|":
            op = text[pos]
            pos += 1
            children = []
            while text[pos] == "(":
                children.append(node())
            pos += 1
            return (op, children)
        if text[pos] == "!":
            pos += 1
            child = node()
            pos += 1
            return ("!", child)
        end = text.index(")", pos)
        attr, _, value = text[pos:end].partition("=")
        pos = end + 1
        return ("=", attr.lower(), value)
    return node()


def matches(tree_, entry):
    kind = tree_[0]
    if kind == "&":
        return all(matches(c, entry) for c in tree_[1])
    if kind == "|":
        return any(matches(c, entry) for c in tree_[1])
    if kind == "!":
        return not matches(tree_[1], entry)
    _, attr, value = tree_
    values = [str(v).lower() for v in entry.get(attr, [])]
    if value == "*":
        return bool(values) or attr == "objectclass"
    if value.endswith("*"):
        return any(v.startswith(value[:-1].lower()) for v in values)
    return value.lower() in values


class FakeAD:
    def __init__(self):
        self.objects, self.acl, self.calls = {}, {}, []
        self.wk = [USERS_WK, COMPUTERS_WK]
        self.guid = 0
        for dn in (BASE, f"CN=Users,{BASE}", f"CN=Computers,{BASE}"):
            self.put(dn, ["container"])

    def put(self, dn, classes, **attrs):
        entry = {"dn": dn, "objectclass": classes}
        for key, value in attrs.items():
            entry[key.lower()] = value if isinstance(value, list) else [value]
        self.guid += 1
        entry.setdefault("objectguid", [f"guid-{self.guid}"])
        self.objects[dn.lower()] = entry
        return entry

    def user(self, name, parent=f"CN=Users,{BASE}", **attrs):
        return self.put(f"CN={name},{parent}", ["top", "person", "user"], samaccountname=name,
                        samaccounttype="805306368", whencreated=attrs.pop("whencreated", "20261130100000.0Z"),
                        **attrs)

    def group(self, name, parent=f"CN=Users,{BASE}", **attrs):
        return self.put(f"CN={name},{parent}", ["top", "group"], samaccountname=name, **attrs)

    def children(self, base, scope):
        key = directory.dn_key(base)
        for entry in list(self.objects.values()):
            d = directory.dn_key(entry["dn"])
            if scope == "base" and d == key:
                yield entry
            elif scope == "one" and len(d) == len(key) + 1 and d[1:] == key:
                yield entry
            elif scope == "sub" and len(d) >= len(key) and d[len(d) - len(key):] == key:
                yield entry

    def search(self, expression, attrs, base=None, scope="sub"):
        base = base or BASE
        if base.lower() not in self.objects:
            return []
        flt = parse_filter(expression)
        return [dict(e) for e in self.children(base, scope) if matches(flt, e)]

    def exists(self, dn):
        return dn.lower() in self.objects

    def add_ou(self, dn, description, marker):
        assert dn.split(",", 1)[1].lower() in self.objects, f"Eltern-OU fehlt: {dn}"
        self.calls.append(("add_ou", dn))
        self.put(dn, ["top", "organizationalUnit"], description=description, admindescription=marker)

    def set_attr(self, dn, attr, value):
        self.calls.append(("set", dn, attr, value))
        self.objects[dn.lower()][attr.lower()] = [value]

    def move(self, dn, parent, rdn=None):
        rdn = rdn or directory.split_dn(dn)[0]
        new = f"{rdn},{parent}"
        self.calls.append(("move", dn, new))
        old_key = directory.dn_key(dn)
        for key in list(self.objects):
            entry = self.objects[key]
            d = directory.split_dn(entry["dn"])
            if [p.lower() for p in d[len(d) - len(old_key):]] == list(old_key):
                rest = d[:len(d) - len(old_key)]
                entry["dn"] = ",".join(rest + [new])
                del self.objects[key]
                self.objects[entry["dn"].lower()] = entry
                if key in self.acl:
                    self.acl[entry["dn"].lower()] = self.acl.pop(key)
        for entry in self.objects.values():   # Mitgliedschaften folgen dem DN
            entry["member"] = [new if m.lower() == dn.lower() else m for m in entry.get("member", [])]
        return new

    def delete(self, dn):
        assert not list(self.children(dn, "one")), f"{dn} nicht leer"
        self.calls.append(("delete", dn))
        del self.objects[dn.lower()]

    def sddl(self, dn):
        return "O:DAG:DAD:AI" + self.acl.get(dn.lower(), "(A;;RP;;;AU)")

    def add_ace(self, dn, ace):
        self.calls.append(("ace", dn, ace))
        self.acl[dn.lower()] = ace + self.acl.get(dn.lower(), "(A;;RP;;;AU)")

    def new_group(self, name, ou, description):
        self.calls.append(("new_group", name, ou))
        self.group(name, f"{ou or 'CN=Users'},{BASE}", description=description)

    def add_member(self, group, member):
        self.calls.append(("member", group, member))
        (g,) = self.search(f"(&(objectClass=group)(sAMAccountName={group}))", [])
        (u,) = self.search(f"(&(objectClass=user)(sAMAccountName={member}))", [])
        self.objects[g["dn"].lower()].setdefault("member", []).append(u["dn"])

    def well_known(self):
        return list(self.wk)

    def replace_well_known(self, old, new):
        self.calls.append(("wk", new))
        self.wk[self.wk.index(old)] = new


def bestand():
    """Server vor ADR 0052: Havora-System mit Dienstkonten, Platzhalter, Server-OU; Gruppen in CN=Users."""
    ad = FakeAD()
    legacy = f"OU=Havora-System,{BASE}"
    ad.put(legacy, ["top", "organizationalUnit"])
    ad.acl[legacy.lower()] = "(D;;DCSDDT;;;WD)"
    ad.user("havora-authelia", legacy)
    ad.user("havora-ldap-mail", legacy)
    ad.user("havora-admin", legacy, useraccountcontrol="514")
    ad.put(f"OU=Server,{legacy}", ["top", "organizationalUnit"])
    ad.acl[f"OU=Server,{legacy}".lower()] = "(OA;;CC;bf967a86;;S-1-5-21-1-2-3-1150)"
    ad.put(f"CN=FILES,OU=Server,{legacy}", ["top", "person", "user", "computer"], samaccountname="FILES$")
    ad.group("havora-service-accounts", member=[f"CN=havora-authelia,{legacy}", f"CN=havora-ldap-mail,{legacy}"])
    ad.group("havora-chat-users", member=[f"CN=anna,CN=Users,{BASE}"])
    ad.user("anna")
    ad.user("ben")
    ad.user("Administrator", iscriticalsystemobject="TRUE")
    return ad


def run(command, cfg, ad, tmp_path, reserved=RESERVED, now=1000):
    return directory.run(command, cfg, ad, reserved, private=tmp_path, now=lambda: now)


def result(tmp_path):
    return json.loads((tmp_path / directory.RESULT).read_text())


# --- Baum ----------------------------------------------------------------------

def test_tree_fresh_marked_and_protected(tmp_path):
    """Erster Durchgang (core rendert noch alt): Baum anlegen, nichts umziehen, nichts umleiten."""
    ad = FakeAD()
    messages, problems = run("tree", config(), ad, tmp_path)
    for node in tree():
        entry = ad.objects[node["dn"].lower()]
        assert entry["admindescription"] == [node["marker"]], node["role"]
    for role in ("base", "system"):
        dn = f"{'OU=Havora' if role == 'base' else 'OU=System,OU=Havora'},{BASE}"
        assert directory.denied(ad.sddl(dn), "DCSDDT")
    assert not directory.denied(ad.sddl(f"OU=Users,OU=Havora,{BASE}"), "DCSDDT")
    assert ad.wk == [USERS_WK, COMPUTERS_WK]
    assert problems == [] and f"OU OU=Havora,{BASE} angelegt" in messages
    state = result(tmp_path)
    assert state["layout"] == "havora" and state["rendered"] == "legacy" and state["migrated"] is True
    # Zweiter Lauf: nichts zu tun
    ad.calls.clear()
    assert run("tree", config(), ad, tmp_path) == ([], [])
    assert not [c for c in ad.calls if c[0] in ("add_ou", "ace", "set", "move")]


def test_tree_finds_renamed_ou_by_marker(tmp_path):
    ad = FakeAD()
    run("tree", config(), ad, tmp_path)
    ad.move(f"OU=Users,OU=Havora,{BASE}", f"OU=Havora,{BASE}", rdn="OU=Mitarbeiter")
    ad.calls.clear()
    messages, _ = run("tree", config(), ad, tmp_path)
    assert messages == [] and not ad.exists(f"OU=Users,OU=Havora,{BASE}")
    assert result(tmp_path)["ous"]["users"] == f"OU=Mitarbeiter,OU=Havora,{BASE}"


def test_tree_marks_existing_ou(tmp_path):
    ad = FakeAD()
    ad.put(f"OU=Havora,{BASE}", ["top", "organizationalUnit"])
    messages, _ = run("tree", config(), ad, tmp_path)
    assert f"OU OU=Havora,{BASE}: Kennzeichen havora:base gesetzt" in messages
    assert ("add_ou", f"OU=Havora,{BASE}") not in ad.calls


# --- Umzug ---------------------------------------------------------------------

def test_migration_waits_for_new_dns(tmp_path):
    """Solange core den alten Baum rendert, bleibt Havora-System, wie es ist; Server-OU entsteht nicht doppelt."""
    ad = bestand()
    run("tree", config(), ad, tmp_path)
    assert ad.exists(f"CN=havora-authelia,OU=Havora-System,{BASE}")
    assert not ad.exists(f"OU=Servers,OU=System,OU=Havora,{BASE}")
    state = result(tmp_path)
    assert state["layout"] == "havora" and state["migrated"] is False and state["users_in_cn_users"] == 2


def test_migration_moves_havora_objects(tmp_path):
    ad = bestand()
    run("tree", config(), ad, tmp_path)
    messages, problems = run("tree", config("havora"), ad, tmp_path)
    sys_ = f"OU=System,OU=Havora,{BASE}"
    assert ad.exists(f"CN=havora-authelia,OU=Service Accounts,{sys_}")
    assert ad.exists(f"CN=havora-ldap-mail,OU=Service Accounts,{sys_}")
    assert ad.exists(f"CN=havora-admin,OU=Reserved,{sys_}")
    # Server-OU selbst umgezogen und umbenannt: Rechte von havora-files bleiben
    servers = f"OU=Servers,{sys_}"
    assert ad.exists(f"CN=FILES,{servers}") and "S-1-5-21-1-2-3-1150" in ad.sddl(servers)
    assert ad.objects[servers.lower()]["admindescription"] == ["havora:servers"]
    # Technische Gruppe aus CN=Users, Mitgliedschaften folgen
    group = ad.objects[f"CN=havora-service-accounts,OU=Groups,{sys_}".lower()]
    assert f"CN=havora-authelia,OU=Service Accounts,{sys_}" in group["member"]
    # Zugangsgruppen des Kunden bleiben (migrate später)
    assert ad.exists(f"CN=havora-chat-users,CN=Users,{BASE}")
    assert not ad.exists(f"OU=Havora-System,{BASE}")
    assert f"leere OU OU=Havora-System,{BASE} gelöscht" in messages and problems == []
    # Standardcontainer umgeleitet
    assert ad.wk == [f"B:32:{directory.WELL_KNOWN['users']}:OU=Users,OU=Havora,{BASE}",
                     f"B:32:{directory.WELL_KNOWN['computers']}:OU=Computers,OU=Havora,{BASE}"]
    state = result(tmp_path)
    assert state["migrated"] is True and state["redirected"]["users"] == f"OU=Users,OU=Havora,{BASE}"
    # idempotent
    ad.calls.clear()
    assert run("tree", config("havora"), ad, tmp_path) == ([], [])


def test_migration_leaves_unknown_objects(tmp_path):
    ad = bestand()
    ad.put(f"OU=Eigenes,OU=Havora-System,{BASE}", ["top", "organizationalUnit"])
    _, problems = run("tree", config("havora"), ad, tmp_path)
    assert any("bleibt in OU=Havora-System" in p for p in problems)
    assert ad.exists(f"OU=Havora-System,{BASE}") and not result(tmp_path)["migrated"]


def test_migration_needs_complete_tree(tmp_path):
    ad = bestand()
    ad.add_ou = lambda dn, description, marker: (_ for _ in ()).throw(RuntimeError("kein Recht"))
    with pytest.raises(RuntimeError):
        run("tree", config("havora"), ad, tmp_path)


def test_redirect_off_restores_defaults(tmp_path):
    ad = FakeAD()
    run("tree", config("havora"), ad, tmp_path)
    assert ad.wk[0].endswith(f":OU=Users,OU=Havora,{BASE}")
    run("tree", config("havora", redirect_defaults=False), ad, tmp_path)
    assert ad.wk == [USERS_WK, COMPUTERS_WK]
    # Vom Kunden woanders hin umgeleitet: bleibt
    ad.wk[0] = f"B:32:{directory.WELL_KNOWN['users']}:OU=Eigen,{BASE}"
    run("tree", config("havora", redirect_defaults=False), ad, tmp_path)
    assert ad.wk[0].endswith(":OU=Eigen," + BASE)


def test_redirect_failure_is_problem(tmp_path):
    ad = FakeAD()

    def refuse(old, new):
        raise RuntimeError("Constraint violation")
    ad.replace_well_known = refuse
    _, problems = run("tree", config("havora"), ad, tmp_path)
    assert any(p.startswith("Standardcontainer für users nicht umgeleitet") for p in problems)


# --- Gruppen und Startmitglieder ---------------------------------------------------

def test_groups_created_in_rendered_ou(tmp_path):
    ad = FakeAD()
    ad.user("anna")
    messages, _ = run("groups", config("havora"), ad, tmp_path)
    owners = ad.objects[f"CN=havora-books-owners,OU=Groups,OU=Havora,{BASE}".lower()]
    assert owners["admindescription"] == ["havora:books"]
    assert owners["description"] == ["Havora: Inhaber in der Buchhaltung (havora-books)"]
    assert ad.exists(f"CN=havora-chat-bots,OU=Groups,OU=System,OU=Havora,{BASE}")
    assert ("new_group", "havora-books-owners", "OU=Groups,OU=Havora") in ad.calls
    assert any(m.startswith("Gruppe havora-books-owners angelegt") for m in messages)
    # Alter Baum: Standardort CN=Users
    ad = FakeAD()
    run("groups", config(), ad, tmp_path)
    assert ad.exists(f"CN=havora-books-owners,CN=Users,{BASE}")


def test_existing_group_untouched(tmp_path):
    ad = FakeAD()
    ad.group("havora-books-owners", f"OU=Buchhaltung,{BASE}", description="eigene")
    run("groups", config("havora"), ad, tmp_path)
    assert ("new_group", "havora-books-owners", "OU=Groups,OU=Havora") not in ad.calls
    entry = ad.objects[f"CN=havora-books-owners,OU=Buchhaltung,{BASE}".lower()]
    assert entry["description"] == ["eigene"] and "admindescription" not in entry


def test_initial_members_once(tmp_path):
    ad = FakeAD()
    ad.user("anna")
    ad.user("ben")
    run("apply", config("havora"), ad, tmp_path)
    owners = ad.objects[f"CN=havora-books-owners,OU=Groups,OU=Havora,{BASE}".lower()]
    chat = ad.objects[f"CN=havora-chat-users,OU=Groups,OU=Havora,{BASE}".lower()]
    assert owners["member"] == [f"CN=anna,CN=Users,{BASE}"]
    assert sorted(chat["member"]) == [f"CN=anna,CN=Users,{BASE}", f"CN=ben,CN=Users,{BASE}"]
    assert "member" not in ad.objects[f"CN=havora-chat-bots,OU=Groups,OU=System,OU=Havora,{BASE}".lower()]
    # Herausgenommen: kommt nicht zurück; neuer Admin der Antwortdatei: einmal dazu
    owners["member"] = []
    ad.user("carl")
    cfg = config("havora", admins=["anna", "carl"])
    messages, _ = run("members", cfg, ad, tmp_path)
    assert owners["member"] == [f"CN=carl,CN=Users,{BASE}"]
    assert messages == ["carl in havora-books-owners aufgenommen (Startmitglied, einmalig)"]
    # Gleichnamig neu angelegtes Konto (anderes whenCreated) zählt als neu
    del ad.objects[f"CN=anna,CN=Users,{BASE}".lower()]
    ad.user("anna", whencreated="20261201000000.0Z")
    run("members", cfg, ad, tmp_path)
    assert f"CN=anna,CN=Users,{BASE}" in owners["member"]


def test_existing_module_group_gets_no_initial_members(tmp_path):
    """Bestand der Module (meet, chat: eigener Vermerk): nur vermerken, niemanden aufnehmen."""
    ad = bestand()
    run("apply", config("havora"), ad, tmp_path)
    chat = ad.objects[f"CN=havora-chat-users,CN=Users,{BASE}".lower()]
    assert chat["member"] == [f"CN=anna,CN=Users,{BASE}"]
    known = json.loads((tmp_path / directory.MEMBERS).read_text())
    assert sorted(known[chat["objectguid"][0]]) == ["anna|20261130100000.0Z", "ben|20261130100000.0Z"]


def test_result_for_core_and_status(tmp_path):
    ad = bestand()
    run("apply", config("havora"), ad, tmp_path)
    state = result(tmp_path)
    assert state["layout"] == "havora" and state["missing_groups"] == [] and state["problems"] == []
    by_name = {g["name"]: g for g in state["groups"]}
    assert by_name["havora-chat-users"]["marked"] is False and by_name["havora-chat-users"]["members"] == 1
    assert by_name["havora-books-owners"] == {
        "name": "havora-books-owners", "module": "books", "members": 1, "marked": True,
        "dn": f"CN=havora-books-owners,OU=Groups,OU=Havora,{BASE}"}
    # Administrator (kritisch) und Dienstkonten zählen nicht
    assert state["users_in_cn_users"] == 2


# --- Host: sync und status -------------------------------------------------------

def test_sync_copies_result(tmp_path):
    source, state = tmp_path / "src.json", tmp_path / "var" / "directory.json"
    source.write_text(json.dumps({"time": 1, "layout": "havora", "groups": []}))
    calls = []

    def runner(args, **kw):
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, "", "")
    assert directory.sync(runner, str(source), state) == 0
    assert calls == [["systemctl", "--user", "-M", "hv-identity@", "start", "havora-identity-directory.service"]]
    assert json.loads(state.read_text())["layout"] == "havora"
    assert oct(state.stat().st_mode & 0o777) == "0o600"
    source.write_text(json.dumps({"layout": "irgendwas"}))
    with pytest.raises(ValueError):
        directory.copy_result(str(source), state)


def status(tmp_path, data, now=10_000):
    path = tmp_path / "state.json"
    if data is not None:
        path.write_text(json.dumps(data))
    return directory.status(path, now=lambda: now)


def test_status(tmp_path):
    ok = {"time": 9_000, "layout": "havora", "migrated": True, "groups": [{"name": "a"}], "missing_groups": [],
          "problems": [], "users_in_cn_users": 0}
    assert status(tmp_path, None).startswith('3 "Identity_Verzeichnis" - noch nicht geprüft')
    assert re.match(r'0 "Identity_Verzeichnis" \S+ Baum OU=Havora, 1 Gruppe\(n\)', status(tmp_path, ok))
    assert "3 Nutzer noch in CN=Users" in status(tmp_path, dict(ok, users_in_cn_users=3))
    assert status(tmp_path, dict(ok, users_in_cn_users=3)).startswith("0 ")
    line = status(tmp_path, dict(ok, missing_groups=["havora-sign-users"]))
    assert line.startswith("1 ") and "Gruppen fehlen: havora-sign-users" in line
    assert status(tmp_path, dict(ok, layout="legacy", missing_ous=["base"])).startswith("1 ")
    assert "Havora-System noch da" in status(tmp_path, dict(ok, migrated=False))
    assert "letzte Prüfung vor" in status(tmp_path, ok, now=9_000 + 3 * 3600)


def test_helpers():
    assert directory.split_dn(r"CN=Doe\, John,OU=X,DC=a") == [r"CN=Doe\, John", "OU=X", "DC=a"]
    assert directory.relative(f"OU=Groups,OU=Havora,{BASE}", BASE) == "OU=Groups,OU=Havora"
    assert directory.same_dn("ou=users, OU=Havora,dc=x", "OU=Users,OU=Havora,DC=X")
    assert directory.denied("O:DAD:(D;;DCSDDT;;;WD)", "DCSDDT")
    assert not directory.denied("O:DAD:(D;;SD;;;WD)", "DCSDDT")


def test_status_refreshes_copy_as_root(tmp_path, monkeypatch, capsys):
    """E2E 2026-11-30: nach dem Umzug im Extra-Durchgang zeigte status bis zum Timer den alten Stand."""
    source, state = tmp_path / "src.json", tmp_path / "state.json"
    state.write_text(json.dumps({"time": 1, "layout": "havora", "migrated": False}))
    source.write_text(json.dumps({"time": 2, "layout": "havora", "migrated": True}))
    monkeypatch.setattr(directory, "SOURCE", str(source))
    monkeypatch.setattr(directory, "STATE", state)
    monkeypatch.setattr(directory.os, "geteuid", lambda: 0)
    monkeypatch.setattr(directory, "copy_result", lambda: directory.write_json(state, json.loads(source.read_text())))
    assert directory.main(["directory", "status"]) == 0
    assert json.loads(state.read_text())["migrated"] is True
    capsys.readouterr()
