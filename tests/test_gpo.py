"""Verwaltete GPOs (scripts/gpo, templates gpo-zeit, identity-gpo) und ADMX-Vorlagen (scripts/admx)."""
import copy
import hashlib
import importlib.machinery
import importlib.util
import io
import json
from pathlib import Path

import jsonschema
import pytest

from test_module import CONFIG, META, SCHEMA, condition, render

ROOT = Path(__file__).resolve().parent.parent


def load(name):
    loader = importlib.machinery.SourceFileLoader(name, str(ROOT / "module" / "scripts" / name))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


gpo = load("gpo")
admx = load("admx")


def config(**identity):
    c = copy.deepcopy(CONFIG)
    c["identity"]["gpo"] = {"time": True}
    c["identity"]["admx"] = {"enabled": True, "windows": "auto", "languages": ["de-DE", "en-US"]}
    c["identity"].update(identity)
    return c


def test_schema_defaults():
    props = SCHEMA["properties"]["identity"]["properties"]
    assert props["gpo"]["properties"]["time"]["default"] is True
    assert props["admx"]["properties"]["languages"]["default"] == ["de-DE", "en-US"]
    jsonschema.validate({"windows": "26H2", "languages": ["fr-FR"]}, props["admx"])
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate({"windows": "neu"}, props["admx"])


def test_zeit_definition():
    data = json.loads(render("gpo-zeit.json.j2", config()))
    assert gpo.validate("identity-zeit", data) == []
    assert data["name"] == "Havora Zeit"
    values = {(p["keyname"], p["valuename"]): p["data"] for p in data["policies"]}
    assert values[("Software\\Policies\\Microsoft\\W32Time\\Parameters", "NtpServer")] == "dc.ad.muster.de,0x1"
    assert values[("Software\\Policies\\Microsoft\\W32Time\\Parameters", "Type")] == "AllSync"
    assert values[("System\\CurrentControlSet\\Services\\W32Time\\TimeProviders\\NtpClient",
                   "SignatureAuthAllowed")] == 0
    entry = next(e for e in META["files"] if e["template"] == "gpo-zeit.json.j2")
    assert entry["dest"] == "/etc/havora/gpo.d/identity-zeit.json"
    assert condition(entry["when"], config())
    assert not condition(entry["when"], config(gpo={"time": False}))


def test_gpo_conf_and_auth():
    data = json.loads(render("identity-gpo.json.j2", config()))
    assert data["domain_dn"] == "DC=ad,DC=muster,DC=de"
    assert data["realm"] == "ad.muster.de"
    assert data["admx"] == {"enabled": True, "windows": "auto", "languages": ["de-DE", "en-US"]}
    auth = render("havora-gpo.auth.j2", config())
    assert "username = havora-gpo" in auth and "password = geheim-gpo_admin" in auth and "domain = MUSTER" in auth
    entry = next(e for e in META["files"] if e["template"] == "havora-gpo.auth.j2")
    assert entry["mode"] == "0600" and entry["dest"] == "{{ home }}/etc/havora-gpo.auth"
    assert "GPO_PASSWORD=geheim-gpo_admin" in render("accounts.env.j2", config())
    assert "havora-gpo" in META["ad_accounts"]
    assert {"name": "gpo_admin", "type": "password"} in META["secrets"]


def test_validate():
    ok = {"name": "Havora X", "policies": [{"keyname": "K", "valuename": "V", "class": "MACHINE",
                                             "type": "REG_DWORD", "data": 1}]}
    assert gpo.validate("x", ok) == []
    assert gpo.validate("X y", ok)
    assert gpo.validate("x", dict(ok, name="Fremd"))
    assert gpo.validate("x", dict(ok, policies=[dict(ok["policies"][0], **{"class": "ALL"})]))
    assert gpo.validate("x", dict(ok, machine_extensions=["kein-guid"]))


def test_load_definitions(tmp_path):
    (tmp_path / "a.json").write_text(json.dumps({"name": "Havora A", "policies": []}))
    (tmp_path / "b.json").write_text(json.dumps({"name": "havora a", "policies": []}))
    (tmp_path / "c.json").write_text("{kaputt")
    found, errors = gpo.load_definitions(tmp_path)
    assert list(found) == ["a"]
    assert len(errors) == 2


def test_parse_show_and_compare():
    text = ("GPO          : {X}\nPolicies     :\n[\n    {\n        \"keyname\": \"Software\\\\A\",\n"
            "        \"valuename\": \"B\",\n        \"class\": \"MACHINE\",\n        \"type\": \"REG_BINARY\",\n"
            "        \"data\": [1, 2]\n    }\n]\n")
    shown = gpo.parse_show(text)
    assert shown == [{"keyname": "Software\\A", "valuename": "B", "class": "MACHINE", "type": "REG_BINARY",
                      "data": [1, 2]}]
    wanted = [{"keyname": "software\\a\\", "valuename": "b", "class": "MACHINE", "type": "REG_BINARY",
               "data": [1, 2]}]
    assert gpo.content_equal(wanted, shown)
    assert not gpo.content_equal([dict(wanted[0], data=[1, 3])], shown)
    assert not gpo.content_equal([dict(wanted[0], **{"class": "BOTH"})], shown)
    assert gpo.parse_show("GPO : {X}\n") == []


def test_gplinks():
    value = ("[LDAP://cn={AAAAAAAA-0000-0000-0000-000000000001},cn=policies,cn=system,DC=ad,DC=x;0]"
             "[LDAP://CN={bbbbbbbb-0000-0000-0000-000000000002},CN=Policies,CN=System,DC=ad,DC=x;1]")
    assert gpo.gplinks(value) == [("{AAAAAAAA-0000-0000-0000-000000000001}", 0),
                                  ("{BBBBBBBB-0000-0000-0000-000000000002}", 1)]


class FakeSamba:
    def __init__(self, gpos=None, links=None, content=None):
        self.conf = {"domain_dn": "DC=ad,DC=muster,DC=de"}
        self.list = gpos or []
        self.link = links or []
        self.content = content or {}
        self.calls = []
        self.counter = 0

    def gpos(self):
        return copy.deepcopy(self.list)

    def links(self):
        return list(self.link)

    def create(self, name):
        self.counter += 1
        guid = "{00000000-0000-0000-0000-%012d}" % self.counter
        self.calls.append(("create", name))
        self.list.append({"guid": guid, "name": name, "mark": "", "dn": f"CN={guid},X"})
        return guid

    def set_attr(self, dn, attr, value):
        self.calls.append(("set", attr, value))
        for g in self.list:
            if g["dn"] == dn or dn.startswith(f"CN={g['guid']},"):
                g["mark" if attr == "adminDescription" else "name"] = value

    def show(self, guid):
        return self.content.get(guid, [])

    def load(self, guid, policies, machine_ext, user_ext):
        self.calls.append(("load", guid, machine_ext, user_ext))
        self.content[guid] = [dict(p) for p in policies]

    def remove(self, guid, policies):
        self.calls.append(("remove", guid, len(policies)))

    def setlink(self, guid):
        self.calls.append(("setlink", guid))
        self.link.append((guid, 0))

    def delete(self, guid):
        self.calls.append(("del", guid))


ROOTCA = {"name": "Havora Root-CA", "module": "pki", "policies": [
    {"keyname": "Software\\Policies\\Microsoft\\SystemCertificates\\Root\\Certificates\\AB", "valuename": "Blob",
     "class": "MACHINE", "type": "REG_BINARY", "data": [32, 0, 0, 0]}]}


def test_sync_create_then_idempotent():
    samba = FakeSamba()
    result = gpo.sync({"pki-root": ROOTCA}, samba, log=lambda *_: None)
    kinds = [c[0] for c in samba.calls]
    assert kinds == ["create", "set", "load", "setlink"]
    assert samba.calls[1] == ("set", "adminDescription", "havora:gpo=pki-root")
    assert samba.calls[2][2] == [gpo.REGISTRY_CSE] and samba.calls[2][3] == []
    assert result["gpos"][0]["changed"] and not result["errors"]
    samba.calls.clear()
    result = gpo.sync({"pki-root": ROOTCA}, samba, log=lambda *_: None)
    assert samba.calls == [] and not result["gpos"][0]["changed"]


def test_sync_replace_rename_and_stale_user_entries():
    guid = "{11111111-0000-0000-0000-000000000000}"
    old = [dict(ROOTCA["policies"][0], keyname="Software\\Policies\\Microsoft\\SystemCertificates\\Root\\Certificates\\OLD"),
           {"keyname": "Software\\X", "valuename": "Y", "class": "USER", "type": "REG_DWORD", "data": 1}]
    samba = FakeSamba([{"guid": guid, "name": "Umbenannt", "mark": "havora:gpo=pki-root", "dn": f"CN={guid},X"}],
                      [(guid, 0)], {guid: old})
    gpo.sync({"pki-root": ROOTCA}, samba, log=lambda *_: None)
    assert ("set", "displayName", "Havora Root-CA") in samba.calls
    assert ("load", guid, [gpo.REGISTRY_CSE], []) in samba.calls
    assert ("remove", guid, 1) in samba.calls
    assert not any(c[0] in ("create", "setlink") for c in samba.calls)


def test_sync_conflict_orphan_disabled_link():
    foreign = "{22222222-0000-0000-0000-000000000000}"
    orphan = "{33333333-0000-0000-0000-000000000000}"
    zeit = "{44444444-0000-0000-0000-000000000000}"
    samba = FakeSamba([
        {"guid": foreign, "name": "Havora Root-CA", "mark": "", "dn": "x"},
        {"guid": orphan, "name": "Havora Alt", "mark": "havora:gpo=alt", "dn": "y"},
        {"guid": zeit, "name": "Havora Zeit", "mark": "havora:gpo=identity-zeit", "dn": "z"}],
        [(zeit, 1)], {zeit: []})
    zeit_def = {"name": "Havora Zeit", "policies": []}
    result = gpo.sync({"pki-root": ROOTCA, "identity-zeit": zeit_def}, samba, log=lambda *_: None)
    assert result["conflicts"] == [{"id": "pki-root", "name": "Havora Root-CA", "guid": foreign}]
    assert ("del", orphan) in samba.calls
    assert result["disabled_links"][0]["guid"] == zeit
    assert not any(c[0] == "create" for c in samba.calls)


def test_status(tmp_path):
    state = tmp_path / "s.json"
    assert gpo.status(state).startswith("3 ")
    gpo.save_state({"gpos": [{"name": "Havora Root-CA"}], "errors": [], "conflicts": [], "disabled_links": [],
                    "deleted": [], "definition_errors": []}, state)
    assert gpo.status(state).startswith('0 "Identity_GPO"')
    gpo.save_state({"gpos": [], "errors": ["x: kaputt"], "conflicts": [], "disabled_links": [], "deleted": []},
                   state)
    assert gpo.status(state).startswith("1 ") and "kaputt" in gpo.status(state)


# --- ADMX -------------------------------------------------------------------

SOURCES = json.loads((ROOT / "module" / "admx" / "sources.json").read_text())


def test_sources():
    windows = SOURCES["windows"]
    assert windows["default"] in windows["versions"]
    for version, entry in windows["versions"].items():
        assert entry["url"].startswith("https://download.microsoft.com/"), version
        assert len(entry["sha256"]) == 64 and entry["format"] == "msi"
    # Keine Dateien von Microsoft im Paket
    assert not list((ROOT / "module").rglob("*.admx")) and not list((ROOT / "module").rglob("*.adml"))


def test_wanted():
    conf = {"admx": {"enabled": True, "windows": "auto", "languages": ["de-DE"]}}
    source, version, entry, langs = admx.wanted(conf, SOURCES)
    assert version == SOURCES["windows"]["default"] and langs == ["de-DE"]
    assert admx.wanted({"admx": {"enabled": False}}, SOURCES) is None
    with pytest.raises(admx.AdmxError):
        admx.wanted({"admx": {"windows": "99H9"}}, SOURCES)


def fake_msi(tmp_path):
    """Archiv-Inhalt wie im MSI von Microsoft: Sprachordner klein (außer en-US)."""
    pd = tmp_path / "Program Files" / "Microsoft Group Policy" / "Windows 11 (26H2)" / "PolicyDefinitions"
    for lang in ("de-de", "en-US", "fr-fr"):
        (pd / lang).mkdir(parents=True)
        (pd / lang / "windows.adml").write_text(lang)
    (pd / "windows.admx").write_text("admx")
    (pd / "inetres.admx").write_text("admx")
    return pd


def test_stage(tmp_path):
    pd = fake_msi(tmp_path / "x")
    n, found, missing = admx.stage(admx.find_policy_definitions(tmp_path / "x"), ["de-DE", "en-US", "it-IT"],
                                   tmp_path / "stage")
    assert n == 2 and found == ["de-DE", "en-US"] and missing == ["it-IT"]
    assert (tmp_path / "stage" / "de-DE" / "windows.adml").read_text() == "de-de"
    assert not (tmp_path / "stage" / "fr-fr").exists()
    assert pd.exists()


def test_admx_sync(tmp_path):
    payload = b"msi-inhalt"
    digest = hashlib.sha256(payload).hexdigest()
    sources = {"windows": {"default": "26H2", "versions": {"26H2": {
        "url": "https://download.microsoft.com/x.msi", "sha256": digest, "format": "msi"}}}}
    conf = {"realm": "ad.muster.de", "auth_file": "/etc/samba/havora-gpo.auth",
            "admx": {"enabled": True, "windows": "auto", "languages": ["de-DE", "en-US"]}}
    sysvol = tmp_path / "sysvol"
    calls = []

    def run(argv, **kw):
        calls.append(argv)
        if argv[0] == admx.MSIEXTRACT:
            fake_msi(Path(argv[2]))
        else:
            central = sysvol / "ad.muster.de" / "Policies" / "PolicyDefinitions"
            central.mkdir(parents=True, exist_ok=True)
            (central / "Windows.admx").write_text("x")

        class R:
            returncode, stdout, stderr = 0, "", ""
        return R()

    def opener(req, timeout):
        assert req.full_url == "https://download.microsoft.com/x.msi"
        return io.BytesIO(payload)

    state = tmp_path / "state.json"
    work = tmp_path / "work"
    work.mkdir()
    kw = dict(run=run, opener=opener, log=lambda *_: None, state_path=state, work=work, sysvol=sysvol)
    assert admx.sync(conf, sources, **kw) == 0
    assert calls[1][:4] == [admx.SAMBA_EXEC, "samba-tool", "gpo", "admxload"]
    assert "--admx-dir=/var/cache/samba/havora-admx/stage" in calls[1]
    saved = json.loads(state.read_text())
    assert saved["windows"]["version"] == "26H2" and saved["windows"]["languages"] == ["de-DE", "en-US"]
    assert admx.status(state).startswith('0 "Identity_ADMX"')
    calls.clear()
    assert admx.sync(conf, sources, **kw) == 0 and calls == []
    # Falsche Prüfsumme: verworfen, Fehler im Status
    sources["windows"]["versions"]["26H2"]["sha256"] = "0" * 64
    assert admx.sync(conf, sources, **kw) == 1
    assert admx.status(state).startswith("1 ") and "SHA-256" in admx.status(state)
    assert not list((work / "download").glob("*.part"))


def test_sysvol_traversable():
    """smbd greift als Nutzer-UID auf sysvol zu: /var/lib/samba (Dataset identity/lib) braucht o+x."""
    text = (ROOT / "module" / "quadlet" / "havora-identity-samba.container").read_text()
    service = text[text.index("[Service]"):]
    assert "ExecStartPre=chmod o+x %h/lib" in service
