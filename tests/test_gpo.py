"""Verwaltete GPOs (scripts/gpo, templates gpo-zeit, identity-gpo) und ADMX-Vorlagen (scripts/admx)."""
import copy
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path

import jinja2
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
    c["identity"]["gpo"] = {"time": True, "security": True}
    c["identity"]["admx"] = {"enabled": None, "windows": "auto", "languages": ["de-DE", "en-US"],
                             "firefox": True, "thunderbird": True, "brave": True}
    c["identity"].update(identity)
    return c


def test_schema_defaults():
    props = SCHEMA["properties"]["identity"]["properties"]
    assert props["gpo"]["properties"]["time"]["default"] is True
    assert props["gpo"]["properties"]["security"]["default"] is True
    # Windows-Vorlagen von Microsoft nur mit Zustimmung (Entscheidung 2026-11-04)
    assert props["admx"]["properties"]["enabled"]["default"] is None
    for name in ("firefox", "thunderbird", "brave"):
        assert props["admx"]["properties"][name]["default"] is True
    jsonschema.validate({"enabled": None}, props["admx"])
    jsonschema.validate({"enabled": False, "brave": False}, props["admx"])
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
    assert data["netbios_domain"] == config()["identity"]["netbios_domain"]
    assert data["admx"] == {"enabled": None, "windows": "auto", "languages": ["de-DE", "en-US"],
                            "firefox": True, "thunderbird": True, "brave": True}
    assert json.loads(render("identity-gpo.json.j2", config(admx=dict(
        config()["identity"]["admx"], enabled=True))))["admx"]["enabled"] is True
    auth = render("havora-gpo.auth.j2", config())
    assert "username = havora-gpo" in auth and "password = geheim-gpo_admin" in auth and "domain = MUSTER" in auth
    entry = next(e for e in META["files"] if e["template"] == "havora-gpo.auth.j2")
    assert entry["mode"] == "0600" and entry["dest"] == "{{ home }}/etc/havora-gpo.auth"
    assert "GPO_PASSWORD=geheim-gpo_admin" in render("accounts.env.j2", config())
    assert "havora-gpo" in META["ad_accounts"]
    assert {"name": "gpo_admin", "type": "password", "rotate": "restart"} in META["secrets"]


def test_sicherheit_definition():
    data = json.loads(render("gpo-sicherheit.json.j2", config()))
    assert gpo.validate("identity-sicherheit", data) == []
    assert data["name"] == "Havora Sicherheit" and data["policies"] == []
    values = data["security"]["registry_values"]
    kerberos = ("MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Kerberos\\Parameters"
                "\\SupportedEncryptionTypes")
    # AES128 (8) + AES256 (16) + künftige Typen, ohne DES (1, 2) und RC4 (4)
    assert values[kerberos] == "4,2147483640" and 2147483640 & 0x7 == 0 and 2147483640 & 0x18 == 0x18
    assert values["MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel"] == "4,5"
    assert values["MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\MSV1_0\\AuditReceivingNTLMTraffic"] == "4,2"
    assert values["MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\MSV1_0\\RestrictSendingNTLMTraffic"] == "4,1"
    assert data["security"]["privilege_rights"] == {"SeDenyInteractiveLogonRight": ["havora-service-accounts"],
                                                    "SeDenyRemoteInteractiveLogonRight": ["havora-service-accounts"]}
    entry = next(e for e in META["files"] if e["template"] == "gpo-sicherheit.json.j2")
    assert entry["dest"] == "/etc/havora/gpo.d/identity-sicherheit.json"
    assert condition(entry["when"], config())
    assert not condition(entry["when"], config(gpo={"time": True, "security": False}))


def test_admx_notice():
    notice = next(n for n in META["notices"] if "admx" in n["when"])
    assert notice["level"] == "info" and "Lizenzbedingungen" in notice["message"]
    assert condition(notice["when"], config())
    for value in (True, False):
        assert not condition(notice["when"], config(admx=dict(config()["identity"]["admx"], enabled=value)))
    units = [u if isinstance(u, str) else u["unit"] for u in META["enable"]]
    assert "havora-identity-admx.timer" in units and "havora-identity-admx.timer" in META["enable"]


def test_render_security():
    sec = {"registry_values": {"MACHINE\\System\\B": "4,5", "MACHINE\\System\\a": "4,1"},
           "privilege_rights": {"SeDenyInteractiveLogonRight": ["havora-service-accounts", "*S-1-5-32-546",
                                                                "havora-service-accounts"]}}
    assert gpo.validate_security(sec) == []
    data = gpo.render_security(sec, lambda name: {"havora-service-accounts": "S-1-5-21-1-2-3-1104"}[name])
    assert data.startswith(b"\xff\xfe")
    text = data.decode("utf-16")
    assert text == ("[Unicode]\r\nUnicode=yes\r\n[Registry Values]\r\nMACHINE\\System\\a=4,1\r\n"
                    "MACHINE\\System\\B=4,5\r\n[Privilege Rights]\r\n"
                    "SeDenyInteractiveLogonRight = *S-1-5-21-1-2-3-1104,*S-1-5-32-546\r\n"
                    "[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n")
    assert gpo.validate_security({"registry_values": {"USER\\X": "4,1"}})
    assert gpo.validate_security({"registry_values": {"MACHINE\\X": "5"}})
    assert gpo.validate_security({"privilege_rights": {"Kaputt": ["a"]}})
    assert gpo.validate_security({"privilege_rights": {"SeDenyInteractiveLogonRight": ["a\nb"]}})
    assert gpo.validate_security({"andere": {}})


def test_extensions_version_gptini(tmp_path):
    # GUIDs wie in der Default Domain Policy (Samba-Provisionierung); …F83E statt …F83A
    # ließ Windows die Sicherheitseinstellungen übergehen (im Windows-E2E gesehen)
    assert gpo.SECURITY_EXT == "[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]"
    reg = "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}]"
    entry = {"keyname": "K", "valuename": "V", "class": "MACHINE", "type": "REG_DWORD", "data": 1}
    assert gpo.wanted_extensions({"policies": [entry], "security": {"x": 1}}) == reg + gpo.SECURITY_EXT
    assert gpo.wanted_extensions({"policies": [], "security": {"x": 1}}) == gpo.SECURITY_EXT
    assert gpo.wanted_extensions({"policies": [dict(entry, **{"class": "USER"})]}) == ""
    assert gpo.wanted_extensions({"policies": [entry]}) == reg
    assert gpo.next_version("65537", "3") == 65538
    assert gpo.next_version("0", "") == 1
    assert gpo.gpt_ini("[General]\nVersion=3\ndisplayName=Neue GPO\n", 4) == \
        "[General]\r\nVersion=4\r\ndisplayName=Neue GPO\r\n"
    assert gpo.gpt_ini("", 1) == "[General]\r\nVersion=1\r\n"
    (tmp_path / "Machine" / "Microsoft").mkdir(parents=True)
    assert gpo.find_path(tmp_path, ("MACHINE", "microsoft")) == tmp_path / "Machine" / "Microsoft"
    assert gpo.find_path(tmp_path, ("MACHINE", "fehlt")) is None


def test_samba_security_calls(tmp_path):
    """put_file und bump_machine_version: smbclient im Container, GPT.INI und versionNumber."""
    guid = "{55555555-0000-0000-0000-000000000000}"
    gdir = tmp_path / "sysvol" / "ad.muster.de" / "Policies" / guid
    gdir.mkdir(parents=True)
    (gdir / "GPT.INI").write_text("[General]\r\nVersion=2\r\n")
    calls = []

    def run(argv, **kw):
        calls.append((argv, kw.get("input")))

        class R:
            returncode, stderr = 0, ""
            stdout = ("versionNumber: 2\n" if argv[1] == "ldbsearch" else "")
        if argv[1] == "smbclient":
            local = argv[-1].split('put "', 1)[1].split('"', 1)[0]
            name = Path(local).name
            assert (tmp_path / "work" / name).exists()
        return R()

    conf = {"realm": "ad.muster.de", "domain_dn": "DC=ad,DC=muster,DC=de", "auth_file": "/etc/samba/a.auth"}
    samba = gpo.Samba(conf, run=run, exec_path="exec", sysvol=tmp_path / "sysvol", work=tmp_path / "work",
                      work_in_container="/var/cache/samba/havora-gpo")
    samba.put_file(guid, gpo.SECEDIT, b"x")
    argv = calls[0][0]
    assert argv[:5] == ["exec", "smbclient", "//127.0.0.1/sysvol", "-A", "/etc/samba/a.auth"]
    assert 'mkdir "ad.muster.de\\Policies\\' + guid + '\\Machine\\Microsoft\\Windows NT"' in argv[-1]
    assert argv[-1].endswith('put "/var/cache/samba/havora-gpo/GptTmpl.inf" "ad.muster.de\\Policies\\'
                             + guid + '\\Machine\\Microsoft\\Windows NT\\SecEdit\\GptTmpl.inf"')
    assert not list((tmp_path / "work").iterdir())
    calls.clear()
    assert samba.bump_machine_version(guid, f"CN={guid},X") == 3
    assert calls[1][0][-1].endswith(f'put "/var/cache/samba/havora-gpo/GPT.INI" "ad.muster.de\\Policies\\{guid}\\GPT.INI"')
    assert calls[2][0][1] == "ldbmodify" and "versionNumber: 3" in calls[2][1]

    def failing(argv, **kw):
        class R:
            returncode, stderr = 0, ""
            stdout = "NT_STATUS_ACCESS_DENIED opening remote file x\n"
        return R()
    samba.run = failing
    with pytest.raises(gpo.GpoError):
        samba.put_file(guid, gpo.SECEDIT, b"x")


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
        self.files = {}
        self.ext = {}
        self.user_ext = {}
        self.sids = {"havora-service-accounts": "S-1-5-21-1-2-3-1104"}

    def gpos(self):
        return copy.deepcopy(self.list)

    def links(self):
        return list(self.link)

    def create(self, name):
        self.counter += 1
        guid = "{00000000-0000-0000-0000-%012d}" % self.counter
        self.calls.append(("create", name))
        self.list.append({"guid": guid, "name": name, "mark": "",
                          "dn": f"CN={guid},CN=Policies,CN=System,{self.conf['domain_dn']}"})
        return guid

    def set_attr(self, dn, attr, value):
        self.calls.append(("set", attr, value))
        if attr == "gPCMachineExtensionNames":
            self.ext[dn] = value
            return
        if attr == "gPCUserExtensionNames":
            self.user_ext[dn] = value
            return
        for g in self.list:
            if g["dn"] == dn or dn.startswith(f"CN={g['guid']},"):
                g["mark" if attr == "adminDescription" else "name"] = value

    def gpo_attrs(self, dn):
        return "0", self.ext.get(dn, "")

    def user_extensions(self, dn):
        return self.user_ext.get(dn, "")

    def sid(self, name):
        if name not in self.sids:
            raise gpo.GpoError(f"{name} fehlt")
        return self.sids[name]

    def read_file(self, guid, parts):
        return self.files.get((guid, parts))

    def put_file(self, guid, parts, data):
        self.calls.append(("put", guid, parts[-1]))
        self.files[(guid, parts)] = data

    def delete_file(self, guid, parts):
        self.calls.append(("delfile", guid, parts[-1]))
        self.files.pop((guid, parts), None)

    def bump_machine_version(self, guid, dn):
        self.calls.append(("bump", guid))
        return 1

    def bump_user_version(self, guid, dn):
        self.calls.append(("bumpuser", guid))
        return 65536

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
    # Definition da, aber fehlerhaft: GPO bleibt stehen
    samba.calls.clear()
    gpo.sync({}, samba, log=lambda *_: None, keep={"alt", "identity-zeit"})
    assert not any(c[0] == "del" for c in samba.calls)


SICHERHEIT = {"name": "Havora Sicherheit", "policies": [], "security": {
    "registry_values": {"MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel": "4,5"},
    "privilege_rights": {"SeDenyInteractiveLogonRight": ["havora-service-accounts"]}}}


def test_sync_security():
    samba = FakeSamba()
    log = []
    result = gpo.sync({"identity-sicherheit": SICHERHEIT}, samba, log=log.append)
    kinds = [c[0] for c in samba.calls]
    # kein Registry.pol (keine policies), GptTmpl.inf, Version, Erweiterung
    assert kinds == ["create", "set", "put", "set", "bump", "setlink"]
    assert samba.calls[3] == ("set", "gPCMachineExtensionNames", gpo.SECURITY_EXT)
    guid = result["gpos"][0]["guid"]
    assert "*S-1-5-21-1-2-3-1104" in samba.files[(guid, gpo.SECEDIT)].decode("utf-16")
    assert result["gpos"][0]["changed"] and not result["errors"]
    # zweiter Lauf: nichts zu tun
    samba.calls.clear()
    result = gpo.sync({"identity-sicherheit": SICHERHEIT}, samba, log=log.append)
    assert samba.calls == [] and not result["gpos"][0]["changed"]
    # von Hand geändert: wieder ersetzt
    samba.files[(guid, gpo.SECEDIT)] = b"anders"
    gpo.sync({"identity-sicherheit": SICHERHEIT}, samba, log=log.append)
    assert [c[0] for c in samba.calls] == ["put", "bump"]
    # Sicherheitsteil fällt weg: Datei und Erweiterung entfernt
    samba.calls.clear()
    gpo.sync({"identity-sicherheit": {"name": "Havora Sicherheit", "policies": []}}, samba, log=log.append)
    assert [c[0] for c in samba.calls] == ["delfile", "set", "bump"]
    assert samba.calls[1] == ("set", "gPCMachineExtensionNames", "")
    # samba-tool gpo load hat die Registry-CSE in die Gruppe der Sicherheit gehängt: repariert
    samba = FakeSamba()
    reg_entry = {"keyname": "K", "valuename": "V", "class": "MACHINE", "type": "REG_DWORD", "data": 1}
    result = gpo.sync({"s": dict(SICHERHEIT, policies=[reg_entry])}, samba, log=log.append)
    dn = next(iter(samba.ext))
    samba.ext[dn] = gpo.SECURITY_EXT[:-1] + gpo.REGISTRY_CSE + "]"
    samba.calls.clear()
    gpo.sync({"s": dict(SICHERHEIT, policies=[reg_entry])}, samba, log=log.append)
    assert samba.ext[dn] == "[" + gpo.REGISTRY_CSE + "]" + gpo.SECURITY_EXT
    assert [c[0] for c in samba.calls] == ["set", "bump"]
    # Gruppe fehlt: Fehler für diese GPO
    samba = FakeSamba()
    samba.sids = {}
    result = gpo.sync({"identity-sicherheit": SICHERHEIT}, samba, log=log.append)
    assert result["errors"] and "havora-service-accounts" in result["errors"][0]


def test_sync_security_upgrade_rdp():
    """GPO von 0.29.0 (nur SeDenyInteractiveLogonRight): der Abgleich schreibt GptTmpl.inf mit RDP-Verweigerung neu."""
    current = json.loads(render("gpo-sicherheit.json.j2", config()))
    old = copy.deepcopy(current)
    del old["security"]["privilege_rights"]["SeDenyRemoteInteractiveLogonRight"]
    samba = FakeSamba()
    log = []
    result = gpo.sync({"identity-sicherheit": old}, samba, log=log.append)
    guid = result["gpos"][0]["guid"]
    assert "SeDenyRemoteInteractiveLogonRight" not in samba.files[(guid, gpo.SECEDIT)].decode("utf-16")
    samba.calls.clear()
    result = gpo.sync({"identity-sicherheit": current}, samba, log=log.append)
    assert [c[0] for c in samba.calls] == ["put", "bump"] and result["gpos"][0]["changed"]
    text = samba.files[(guid, gpo.SECEDIT)].decode("utf-16")
    assert "SeDenyInteractiveLogonRight = *S-1-5-21-1-2-3-1104\r\n" in text
    assert "SeDenyRemoteInteractiveLogonRight = *S-1-5-21-1-2-3-1104\r\n" in text
    samba.calls.clear()
    gpo.sync({"identity-sicherheit": current}, samba, log=log.append)
    assert samba.calls == []


# --- Netzlaufwerke (Drives.xml) ---------------------------------------------

DRIVES = [
    {"letter": "Z", "path": "\\\\fs.ad.muster.de\\Daten", "label": "Daten",
     "groups": ["Freigabe Daten", "Freigabe Daten (lesen)"]},
    {"letter": "P", "path": "\\\\fs.ad.muster.de\\Projekte & Co", "label": "Projekte", "groups": ["Projekte"],
     "action": "R", "persistent": True}]
DRIVE_SIDS = {"Freigabe Daten": "S-1-5-21-1-2-3-1202", "Freigabe Daten (lesen)": "S-1-5-21-1-2-3-1203",
              "Projekte": "S-1-5-21-1-2-3-1201"}
NETZ = {"name": "Havora Netzlaufwerke", "module": "files", "policies": [], "drives": DRIVES}


def xml_tree(data):
    """Elemente als (Tag, Attribute ohne changed/uid, Kinder) zum Vergleich ohne Leerraum."""
    import xml.etree.ElementTree as ET

    def walk(e):
        attrs = {k: v for k, v in e.attrib.items() if k not in ("changed", "uid")}
        return (e.tag, attrs, [walk(c) for c in e])
    return walk(ET.fromstring(data))


def items_of(data):
    import xml.etree.ElementTree as ET
    return list(ET.fromstring(data))


def summary(data):
    """[(Aktion, Buchstabe, [(not, SID)])] der Elemente von Drives.xml."""
    out = []
    for i in items_of(data):
        p = i.find("Properties")
        f = i.find("Filters")
        groups = [(g.get("not"), g.get("sid")) for g in f] if f is not None else []
        out.append((p.get("action"), p.get("letter") if p.get("useLetter") == "1" else "*", groups))
    return out


DAY = 86400
T0 = 1_800_000_000


def test_render_drives_reference():
    resolved, warnings = gpo.resolve_drives(DRIVES, lookup(DRIVE_SIDS))
    assert warnings == []
    data = gpo.render_drives("files-drives", resolved, "MUSTER", "2026-11-08 10:00:00")
    assert data.startswith(b'<?xml version="1.0" encoding="utf-8"?>\r\n<Drives ')
    reference = (ROOT / "tests" / "fixtures-drives.xml").read_bytes()
    assert xml_tree(data) == xml_tree(reference)
    # feste uid je GPO, Laufwerk und Element (Löschen bzw. Zuordnung), im GUID-Format
    uids = [d.get("uid") for d in items_of(data)]
    assert uids == [gpo.delete_uid("files-drives", "P"), gpo.drive_uid("files-drives", "P"),
                    gpo.delete_uid("files-drives", "Z"), gpo.drive_uid("files-drives", "Z")]
    assert all(gpo.GUID.fullmatch(u) for u in uids) and len(set(uids)) == 4
    assert gpo.delete_uid("files-drives", "P") != gpo.delete_uid("x", "P")
    assert 'changed="2026-11-08 10:00:00"' in data.decode()
    # nur der Zeitstempel unterscheidet: gleich
    later = gpo.render_drives("files-drives", resolved, "MUSTER", "2027-01-01 00:00:00")
    assert later != data and gpo.drives_equal(later, data)
    assert not gpo.drives_equal(gpo.render_drives("files-drives", resolved[:1], "MUSTER"), data)
    assert gpo.drives_equal(None, None) and not gpo.drives_equal(None, data)


def test_render_drives_remove_all_legacy():
    """remove_all_first: true (Altlast 0.37.0–0.40.0): „Löschen, alle ab A:“ vorn, keine Einzel-Löschelemente."""
    resolved, _ = gpo.resolve_drives(DRIVES, lookup(DRIVE_SIDS))
    data = gpo.render_drives("files-drives", resolved, "MUSTER", "2026-11-07 10:00:00", remove_all=True)
    reference = (ROOT / "tests" / "fixtures-drives-remove-all.xml").read_bytes()
    assert xml_tree(data) == xml_tree(reference)
    uids = [d.get("uid") for d in items_of(data)]
    assert uids == [gpo.remove_all_uid("files-drives"), gpo.drive_uid("files-drives", "P"),
                    gpo.drive_uid("files-drives", "Z")]
    assert not gpo.drives_equal(gpo.render_drives("files-drives", resolved, "MUSTER"), data)


def test_render_drives_retired_skipped_and_delete_action():
    resolved, _ = gpo.resolve_drives([dict(DRIVES[0], action="D")], lookup(DRIVE_SIDS))
    data = gpo.render_drives("g", resolved, "MUSTER", skipped=["Q"], retired=["X", "B"])
    # sortiert nach Buchstaben; frühere (X, B) und übersprungene (Q) ohne Zielgruppe;
    # Laufwerk mit eigener Aktion D bekommt kein zusätzliches Löschelement
    assert summary(data) == [
        ("D", "B", []), ("D", "Q", []), ("D", "X", []),
        ("D", "Z", [("0", "S-1-5-21-1-2-3-1202"), ("0", "S-1-5-21-1-2-3-1203")])]
    assert [i.get("uid") for i in items_of(data)][:3] == [gpo.delete_uid("g", x) for x in "BQX"]
    # nur frühere Buchstaben: nur Löschelemente
    assert summary(gpo.render_drives("g", [], retired=["P"])) == [("D", "P", [])]
    assert gpo.drive_letters(data) == {"B", "Q", "X", "Z"}
    assert gpo.drive_letters(None) == set() and gpo.drive_letters(b"<kaputt") == set()


def lookup(sids):
    """resolve() wie Samba.sid: GpoError, wenn die Gruppe fehlt."""
    def resolve(name):
        if name not in sids:
            raise gpo.GpoError(f"{name} fehlt")
        return sids[name]
    return resolve


def test_drives_targeting_sid_and_missing_group():
    drives = [dict(DRIVES[0], groups=["*S-1-5-21-9-9-9-513"]), DRIVES[1]]
    resolved, warnings = gpo.resolve_drives(drives, lookup({}))
    # SID direkt, Laufwerk P übersprungen (Gruppe fehlt noch)
    assert [d["letter"] for d, _ in resolved] == ["Z"]
    assert resolved[0][1] == [("S-1-5-21-9-9-9-513", "S-1-5-21-9-9-9-513")]
    assert len(warnings) == 1 and "Laufwerk P" in warnings[0] and "Projekte" in warnings[0]
    text = gpo.render_drives("x", resolved, "MUSTER").decode()
    assert 'name="S-1-5-21-9-9-9-513" sid="S-1-5-21-9-9-9-513"' in text
    # eine von zwei Gruppen fehlt: ganzes Laufwerk übersprungen
    resolved, warnings = gpo.resolve_drives(DRIVES[:1], lookup({"Freigabe Daten": "S-1-5-21-1"}))
    assert resolved == [] and "Freigabe Daten (lesen)" in warnings[0]


def test_validate_drives():
    ok = dict(NETZ)
    assert gpo.validate("files-drives", ok) == []
    bad = [
        dict(DRIVES[0], letter="z"), dict(DRIVES[0], letter="ZZ"), dict(DRIVES[0], path="//srv/x"),
        dict(DRIVES[0], path="\\\\srv"), dict(DRIVES[0], groups=[]), dict(DRIVES[0], groups=["a,b"]),
        dict(DRIVES[0], groups=[" x"]), dict(DRIVES[0], action="X"), dict(DRIVES[0], persistent="ja"),
        dict(DRIVES[0], label="a\nb"), dict(DRIVES[0], extra=1)]
    for drive in bad:
        assert gpo.validate("files-drives", dict(NETZ, drives=[drive])), drive
    assert gpo.validate("files-drives", dict(NETZ, drives=[DRIVES[0], DRIVES[0]]))
    assert gpo.validate("files-drives", dict(NETZ, drives={}))
    assert gpo.validate("files-drives", dict(NETZ, drives=[])) == []
    assert gpo.validate("files-drives", dict(NETZ, remove_all_first=True)) == []
    assert gpo.validate("files-drives", dict(NETZ, remove_all_first="ja"))
    assert gpo.ldap_escape("Freigabe Daten (lesen)") == "Freigabe Daten \\28lesen\\29"


def test_user_extensions_and_version():
    assert gpo.DRIVES_EXT == "[{5794DAFD-BE60-433F-88A2-1A31939AC01F}{2EA1A81B-48E5-45E9-8BB7-A6E3AC170006}]"
    null = "[{00000000-0000-0000-0000-000000000000}{2EA1A81B-48E5-45E9-8BB7-A6E3AC170006}]"
    assert gpo.wanted_user_extensions(NETZ, True) == null + gpo.DRIVES_EXT
    assert gpo.wanted_user_extensions(NETZ, False) == ""
    user = {"keyname": "K", "valuename": "V", "class": "USER", "type": "REG_DWORD", "data": 1}
    assert gpo.wanted_user_extensions(dict(NETZ, policies=[user]), True) == \
        null + "[" + gpo.REGISTRY_CSE + "]" + gpo.DRIVES_EXT
    # Benutzer-Teil in den oberen 16 Bit
    assert gpo.next_version("65538", "3", user=True) == 131074
    assert gpo.next_version("0", "", user=True) == 65536


def netz_samba():
    samba = FakeSamba()
    samba.conf["netbios_domain"] = "MUSTER"
    samba.sids.update(DRIVE_SIDS)
    return samba


def test_sync_drives():
    samba = netz_samba()
    log, retired = [], {}
    result = gpo.sync({"files-drives": NETZ}, samba, log=log.append, retired=retired, now=lambda: T0)
    kinds = [c[0] for c in samba.calls]
    assert kinds == ["create", "set", "put", "set", "bumpuser", "setlink"]
    assert samba.calls[2][2] == "Drives.xml"
    guid = result["gpos"][0]["guid"]
    dn = f"CN={guid},CN=Policies,CN=System,{samba.conf['domain_dn']}"
    assert samba.user_ext[dn] == gpo.wanted_user_extensions(NETZ, True)
    xml = samba.files[(guid, gpo.DRIVES_XML)]
    assert 'name="MUSTER\\Freigabe Daten (lesen)" sid="S-1-5-21-1-2-3-1203"' in xml.decode()
    # je Laufwerk: Löschen genau dieses Buchstabens für Nichtmitglieder, dann die Zuordnung;
    # kein „alle Netzlaufwerke trennen“ mehr (useLetter 0)
    assert [a for a, _, _ in summary(xml)] == ["D", "R", "D", "U"]
    assert "*" not in [x for _, x, _ in summary(xml)]
    assert result["gpos"][0]["drives"] == 2 and not result["warnings"] and not result["errors"]
    assert retired == {} and result["gpos"][0]["retired_drives"] == []
    # zweiter Lauf: nichts zu tun (auch nicht wegen des Zeitstempels)
    samba.calls.clear()
    result = gpo.sync({"files-drives": NETZ}, samba, log=log.append, retired=retired, now=lambda: T0 + 60)
    assert samba.calls == [] and not result["gpos"][0]["changed"]
    # Laufwerk P entfernt: P bleibt als Löschelement für alle (früherer Buchstabe), Frist ab jetzt
    samba.calls.clear()
    result = gpo.sync({"files-drives": dict(NETZ, drives=DRIVES[:1])}, samba, log=log.append, retired=retired,
                      now=lambda: T0 + DAY)
    assert [c[0] for c in samba.calls] == ["put", "bumpuser"]
    assert [(a, x) for a, x, _ in summary(samba.files[(guid, gpo.DRIVES_XML)])] == \
        [("D", "P"), ("D", "Z"), ("U", "Z")]
    assert summary(samba.files[(guid, gpo.DRIVES_XML)])[0][2] == []
    assert retired == {"files-drives": {"P": T0 + DAY}} and result["gpos"][0]["retired_drives"] == ["P"]
    # unverändert bis kurz vor Ablauf der Frist
    samba.calls.clear()
    gpo.sync({"files-drives": dict(NETZ, drives=DRIVES[:1])}, samba, log=log.append, retired=retired,
             now=lambda: T0 + DAY + gpo.RETIRE_DAYS * DAY - 1)
    assert samba.calls == [] and retired == {"files-drives": {"P": T0 + DAY}}
    # keine Laufwerke mehr (Definition bleibt): nur noch Löschelemente für P und Z
    samba.calls.clear()
    gpo.sync({"files-drives": dict(NETZ, drives=[])}, samba, log=log.append, retired=retired,
             now=lambda: T0 + 2 * DAY)
    assert [c[0] for c in samba.calls] == ["put", "bumpuser"]
    assert summary(samba.files[(guid, gpo.DRIVES_XML)]) == [("D", "P", []), ("D", "Z", [])]
    assert samba.user_ext[dn] == gpo.wanted_user_extensions(NETZ, True)
    assert retired == {"files-drives": {"P": T0 + DAY, "Z": T0 + 2 * DAY}}
    # Frist für P abgelaufen: nur noch Z
    samba.calls.clear()
    gpo.sync({"files-drives": dict(NETZ, drives=[])}, samba, log=log.append, retired=retired,
             now=lambda: T0 + DAY + gpo.RETIRE_DAYS * DAY)
    assert summary(samba.files[(guid, gpo.DRIVES_XML)]) == [("D", "Z", [])]
    assert retired == {"files-drives": {"Z": T0 + 2 * DAY}}
    assert any("P: Frist" in line for line in log)
    # auch Z abgelaufen: Datei und Erweiterung weg, Zustand leer; die Definition ist
    # jetzt leer (keine Einträge, keine Laufwerke, keine früheren Buchstaben): GPO gelöscht
    samba.calls.clear()
    result = gpo.sync({"files-drives": dict(NETZ, drives=[])}, samba, log=log.append, retired=retired,
                      now=lambda: T0 + 2 * DAY + gpo.RETIRE_DAYS * DAY)
    assert [c[0] for c in samba.calls] == ["delfile", "set", "bumpuser", "del"]
    assert samba.user_ext[dn] == "" and retired == {}
    assert result["gpos"] == [] and result["deleted"][0]["guid"] == guid
    # Definition weg: GPO gelöscht wie bisher, Zustand der GPO verworfen
    samba.calls.clear()
    retired["files-drives"] = {"Q": T0}
    result = gpo.sync({}, samba, log=log.append, retired=retired, now=lambda: T0)
    assert samba.calls == [("del", guid)] and retired == {}


def test_sync_empty_definition():
    """Leere Definition (havora-files ohne Laufwerke bzw. nach module disable files):
    keine GPO anlegen; eine vorhandene bleibt nur, solange es frühere Buchstaben gibt."""
    samba = netz_samba()
    empty = dict(NETZ, drives=[])
    result = gpo.sync({"files-drives": empty}, samba, log=[].append, retired={}, now=lambda: T0)
    assert samba.calls == [] and result["gpos"] == [] and not result["errors"]
    # Laufwerke, dann Modul abgeschaltet (drives: []): GPO bleibt mit Löschelementen bis zur Frist
    retired = {}
    result = gpo.sync({"files-drives": NETZ}, samba, log=[].append, retired=retired, now=lambda: T0)
    guid = result["gpos"][0]["guid"]
    samba.list[0]["mark"] = "havora:gpo=files-drives"
    samba.calls.clear()
    result = gpo.sync({"files-drives": empty}, samba, log=[].append, retired=retired, now=lambda: T0 + DAY)
    assert summary(samba.files[(guid, gpo.DRIVES_XML)]) == [("D", "P", []), ("D", "Z", [])]
    assert ("del", guid) not in samba.calls and result["gpos"][0]["retired_drives"] == ["P", "Z"]
    # Trockenlauf nach Ablauf: würde löschen, tut es aber nicht
    samba.calls.clear()
    log = []
    gpo.sync({"files-drives": empty}, samba, dry_run=True, log=log.append, retired=dict(retired),
             now=lambda: T0 + DAY + gpo.RETIRE_DAYS * DAY)
    assert samba.calls == [] and any("würde gelöscht" in line for line in log)
    # nach Ablauf: GPO weg, ein neuer Lauf legt nichts an
    gpo.sync({"files-drives": empty}, samba, log=[].append, retired=retired,
             now=lambda: T0 + DAY + gpo.RETIRE_DAYS * DAY)
    assert ("del", guid) in samba.calls and retired == {}
    samba.list.clear()
    samba.calls.clear()
    gpo.sync({"files-drives": empty}, samba, log=[].append, retired=retired, now=lambda: T0 + 200 * DAY)
    assert samba.calls == []


def test_sync_drives_letter_returns():
    samba = netz_samba()
    retired = {}
    result = gpo.sync({"files-drives": NETZ}, samba, log=[].append, retired=retired, now=lambda: T0)
    guid = result["gpos"][0]["guid"]
    gpo.sync({"files-drives": dict(NETZ, drives=DRIVES[:1])}, samba, log=[].append, retired=retired,
             now=lambda: T0)
    assert retired == {"files-drives": {"P": T0}}
    # P kommt zurück (andere Freigabe): wieder verwaltet, nicht mehr früher
    other = dict(DRIVES[1], path="\\\\fs.ad.muster.de\\Neu")
    gpo.sync({"files-drives": dict(NETZ, drives=[DRIVES[0], other])}, samba, log=[].append, retired=retired,
             now=lambda: T0)
    assert retired == {}
    assert [(a, x) for a, x, _ in summary(samba.files[(guid, gpo.DRIVES_XML)])] == \
        [("D", "P"), ("R", "P"), ("D", "Z"), ("U", "Z")]


def test_sync_drives_migration_from_remove_all():
    """Erster Lauf nach dem Update: Drives.xml von 0.37.0 (alle trennen, P, Z), Zustand leer;
    Buchstaben aus der Datei, die nicht mehr in der Definition stehen, gelten ab jetzt als früher."""
    samba = netz_samba()
    retired = {}
    result = gpo.sync({"files-drives": dict(NETZ, remove_all_first=True)}, samba, log=[].append,
                      retired=retired, now=lambda: T0)
    guid = result["gpos"][0]["guid"]
    assert summary(samba.files[(guid, gpo.DRIVES_XML)])[0][:2] == ("D", "*")
    samba.list[0]["mark"] = "havora:gpo=files-drives"
    samba.calls.clear()
    gpo.sync({"files-drives": dict(NETZ, drives=DRIVES[:1])}, samba, log=[].append, retired=retired,
             now=lambda: T0 + DAY)
    assert [c[0] for c in samba.calls] == ["put", "bumpuser"]
    assert [(a, x) for a, x, _ in summary(samba.files[(guid, gpo.DRIVES_XML)])] == \
        [("D", "P"), ("D", "Z"), ("U", "Z")]
    assert retired == {"files-drives": {"P": T0 + DAY}}
    # Trockenlauf ändert den Zustand nicht dauerhaft (main speichert ihn dann nicht)
    samba.calls.clear()
    gpo.sync({"files-drives": dict(NETZ, drives=[])}, samba, dry_run=True, log=[].append, retired={},
             now=lambda: T0)
    assert samba.calls == []


def test_sync_drives_missing_group_then_later():
    samba = FakeSamba()
    samba.sids.update({"Projekte": "S-1-5-21-1-2-3-1201"})
    log = []
    result = gpo.sync({"files-drives": NETZ}, samba, log=log.append, retired={}, now=lambda: T0)
    # Z übersprungen (nur Löschelement ohne Zielgruppe), P geschrieben, kein Fehler, aber WARN
    assert not result["errors"] and len(result["warnings"]) == 1
    assert "Laufwerk Z" in result["warnings"][0] and result["warnings"][0].startswith("Havora Netzlaufwerke: ")
    guid = result["gpos"][0]["guid"]
    assert [(a, x) for a, x, _ in summary(samba.files[(guid, gpo.DRIVES_XML)])] == \
        [("D", "P"), ("R", "P"), ("D", "Z")]
    # nächster Lauf: Gruppen jetzt da, Z kommt dazu
    samba.sids.update(DRIVE_SIDS)
    samba.calls.clear()
    result = gpo.sync({"files-drives": NETZ}, samba, log=log.append, retired={}, now=lambda: T0)
    assert not result["warnings"] and [c[0] for c in samba.calls] == ["put", "bumpuser"]
    assert 'letter="Z"' in samba.files[(guid, gpo.DRIVES_XML)].decode()
    # keine Gruppe da: nur die Löschelemente der beiden Buchstaben, GPO angelegt
    samba = FakeSamba()
    result = gpo.sync({"files-drives": NETZ}, samba, log=log.append, retired={}, now=lambda: T0)
    assert [c[0] for c in samba.calls] == ["create", "set", "put", "set", "bumpuser", "setlink"]
    assert len(result["warnings"]) == 2
    guid = result["gpos"][0]["guid"]
    assert summary(samba.files[(guid, gpo.DRIVES_XML)]) == [("D", "P", []), ("D", "Z", [])]


def test_sync_drives_remove_all_switch():
    samba = netz_samba()
    log, retired = [], {}
    result = gpo.sync({"files-drives": dict(NETZ, remove_all_first=True)}, samba, log=log.append,
                      retired=retired, now=lambda: T0)
    guid = result["gpos"][0]["guid"]
    assert [(a, x) for a, x, _ in summary(samba.files[(guid, gpo.DRIVES_XML)])] == \
        [("D", "*"), ("R", "P"), ("U", "Z")]
    # Umschalten auf den Standard (false): Datei neu mit Einzel-Löschelementen, Version erhöht
    samba.calls.clear()
    gpo.sync({"files-drives": NETZ}, samba, log=log.append, retired=retired, now=lambda: T0)
    assert [c[0] for c in samba.calls] == ["put", "bumpuser"]
    assert [a for a, _, _ in summary(samba.files[(guid, gpo.DRIVES_XML)])] == ["D", "R", "D", "U"]
    # idempotent: nichts mehr zu tun
    samba.calls.clear()
    gpo.sync({"files-drives": NETZ}, samba, log=log.append, retired=retired, now=lambda: T0)
    assert samba.calls == []


def test_drive_state_load_save(tmp_path):
    path = tmp_path / "gpo-drives.json"
    assert gpo.load_drive_state(path) == {}
    gpo.save_drive_state({"files-drives": {"P": T0}, "leer": {}}, path)
    assert json.loads(path.read_text()) == {"files-drives": {"P": T0}}
    assert gpo.load_drive_state(path) == {"files-drives": {"P": T0}}
    # Unsinn wird verworfen statt den Abgleich abzubrechen
    path.write_text('{"a": {"p": 1, "Q": "x", "R": 5}, "B!": {"S": 1}, "c": [1]}')
    assert gpo.load_drive_state(path) == {"a": {"R": 5}}
    path.write_text("kaputt")
    assert gpo.load_drive_state(path) == {}


def test_status_warnings(tmp_path):
    state = tmp_path / "s.json"
    gpo.save_state({"gpos": [{"name": "Havora Netzlaufwerke"}], "errors": [], "conflicts": [],
                    "disabled_links": [], "deleted": [], "definition_errors": [],
                    "warnings": ["Havora Netzlaufwerke: Laufwerk Z: fehlt"]}, state)
    line = gpo.status(state)
    assert line.startswith("1 ") and "Laufwerk Z" in line


def test_samba_user_version_and_sid_escape(tmp_path):
    guid = "{66666666-0000-0000-0000-000000000000}"
    gdir = tmp_path / "sysvol" / "ad.muster.de" / "Policies" / guid
    gdir.mkdir(parents=True)
    (gdir / "GPT.INI").write_text("[General]\r\nVersion=3\r\n")
    calls = []

    def run(argv, **kw):
        calls.append((argv, kw.get("input")))

        class R:
            returncode, stderr = 0, ""
            stdout = ""
        if argv[1] == "ldbsearch":
            R.stdout = ("versionNumber: 3\n" if "versionNumber" in argv
                        else "dn: CN=x\nobjectSid: S-1-5-21-1-2-3-1203\n")
        return R()

    conf = {"realm": "ad.muster.de", "domain_dn": "DC=ad,DC=muster,DC=de", "auth_file": "/a"}
    samba = gpo.Samba(conf, run=run, exec_path="exec", sysvol=tmp_path / "sysvol", work=tmp_path / "work")
    assert samba.bump_user_version(guid, f"CN={guid},X") == 65539
    assert calls[-1][0][1] == "ldbmodify" and "versionNumber: 65539" in calls[-1][1]
    calls.clear()
    assert samba.sid("Freigabe Daten (lesen)") == "S-1-5-21-1-2-3-1203"
    assert "(sAMAccountName=Freigabe Daten \\28lesen\\29)" in calls[0][0]
    samba.put_file(guid, gpo.DRIVES_XML, b"x")
    assert calls[-1][0][-1].endswith('\\User\\Preferences\\Drives\\Drives.xml"')
    assert 'mkdir "ad.muster.de\\Policies\\' + guid + '\\User\\Preferences"' in calls[-1][0][-1]


def test_status(tmp_path):
    state = tmp_path / "s.json"
    assert gpo.status(state, conf=tmp_path / "fehlt.json").startswith("3 ")
    gpo.save_state({"gpos": [{"name": "Havora Root-CA"}], "errors": [], "conflicts": [], "disabled_links": [],
                    "deleted": [], "definition_errors": []}, state)
    assert gpo.status(state).startswith('0 "Identity_GPO"')
    gpo.save_state({"gpos": [], "errors": ["x: kaputt"], "conflicts": [], "disabled_links": [], "deleted": []},
                   state)
    assert gpo.status(state).startswith("1 ") and "kaputt" in gpo.status(state)


def test_status_first_sync_pending(tmp_path):
    """Nach dem ersten apply gibt es noch kein Ergebnis: Der Timer gleicht frühestens 5 min nach dem
    Booten ab (OnBootSec), die Path-Unit sieht vorher geschriebene Dateien nicht. 30 min Schonfrist
    ab der Einstellungsdatei (von apply geschrieben) wie bei havora-archive, danach WARN statt UNKNOWN
    (E2E 2026-11-08: „3 Identity_GPO - noch nicht abgeglichen“ direkt nach apply)."""
    state, conf = tmp_path / "s.json", tmp_path / "identity-gpo.json"
    conf.write_text("{}")
    written = conf.stat().st_mtime
    line = gpo.status(state, now=lambda: written + 60, conf=conf)
    assert line.startswith('0 "Identity_GPO"') and "ausstehend" in line
    line = gpo.status(state, now=lambda: written + 31 * 60, conf=conf)
    assert line.startswith('1 "Identity_GPO"') and "noch nicht abgeglichen" in line and "31 min" in line
    # Ohne Einstellungsdatei (identity nicht eingerichtet) bleibt es UNKNOWN
    assert gpo.status(state, conf=tmp_path / "fehlt.json").startswith("3 ")


# --- ADMX -------------------------------------------------------------------

SOURCES = json.loads((ROOT / "module" / "admx" / "sources.json").read_text())


def test_sources():
    windows = SOURCES["windows"]
    assert windows["default"] in windows["versions"] and windows["consent"] is True
    for version, entry in windows["versions"].items():
        assert entry["url"].startswith("https://download.microsoft.com/"), version
        assert len(entry["sha256"]) == 64 and entry["format"] == "msi"
    hosts = {"firefox": "https://github.com/mozilla/policy-templates/releases/download/",
             "thunderbird": "https://raw.githubusercontent.com/thunderbird/policy-templates/",
             "brave": "https://github.com/brave/brave-browser/releases/download/"}
    for name, prefix in hosts.items():
        source = SOURCES[name]
        assert source["default"] in source["versions"] and source["admx"] == f"{name}.admx"
        assert "MPL-2.0" in source["license"]
        for version, entry in source["versions"].items():
            files = entry["files"] if entry["format"] == "files" else [entry]
            for f in files:
                assert f["url"].startswith(prefix), (name, version)
                assert len(f["sha256"]) == 64
    # Thunderbird: fester Commit, nicht master
    tb = SOURCES["thunderbird"]["versions"][SOURCES["thunderbird"]["default"]]
    assert all(f"/{tb['commit']}/" in f["url"] for f in tb["files"]) and len(tb["commit"]) == 40
    # Office, Edge, Chrome bleiben vorbereitet und inaktiv
    assert set(SOURCES["prepared"]) - {"_comment"} == {"office", "edge", "chrome"}
    assert not set(SOURCES) & {"office", "edge", "chrome"}
    # Keine Dateien von Microsoft im Paket
    assert not list((ROOT / "module").rglob("*.admx")) and not list((ROOT / "module").rglob("*.adml"))


def test_wanted():
    conf = {"admx": {"enabled": True, "windows": "auto", "languages": ["de-DE"]}}
    targets, langs, off = admx.wanted(conf, SOURCES)
    assert list(targets) == ["windows", "firefox", "thunderbird", "brave"] and langs == ["de-DE"] and off == {}
    assert targets["windows"][0] == SOURCES["windows"]["default"]
    # ohne Zustimmung (nicht gesetzt) bzw. abgelehnt: kein Windows, Mozilla und Brave schon
    for value, reason in ((None, "Zustimmung fehlt"), (False, "abgelehnt")):
        targets, _, off = admx.wanted({"admx": {"enabled": value}}, SOURCES)
        assert list(targets) == ["firefox", "thunderbird", "brave"] and reason in off["windows"]
    targets, _, off = admx.wanted({"admx": {}}, SOURCES)
    assert "windows" not in targets
    targets, _, off = admx.wanted({"admx": {"enabled": None, "brave": False}}, SOURCES)
    assert "brave" not in targets and "brave" in off
    with pytest.raises(admx.AdmxError):
        admx.wanted({"admx": {"enabled": True, "windows": "99H9"}}, SOURCES)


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
    # fehlende Sprache: en-US als Ersatz
    assert (tmp_path / "stage" / "it-IT" / "windows.adml").read_text() == "en-US"
    assert not (tmp_path / "stage" / "fr-fr").exists()
    assert pd.exists()


def test_stage_fallback_keeps_existing(tmp_path):
    """Thunderbird (nur en-US) überschreibt die deutsche mozilla.adml von Firefox nicht."""
    pd = tmp_path / "tb"
    (pd / "en-US").mkdir(parents=True)
    (pd / "thunderbird.admx").write_text("x")
    (pd / "mozilla.admx").write_text("x")
    (pd / "en-US" / "thunderbird.adml").write_text("en")
    (pd / "en-US" / "mozilla.adml").write_text("en")
    central = tmp_path / "central"
    (central / "de-DE").mkdir(parents=True)
    (central / "de-DE" / "Mozilla.adml").write_text("de")
    n, found, missing = admx.stage(pd, ["de-DE", "en-US"], tmp_path / "stage", central)
    assert n == 2 and found == ["en-US"] and missing == ["de-DE"]
    assert sorted(p.name for p in (tmp_path / "stage" / "de-DE").iterdir()) == ["thunderbird.adml"]
    assert (tmp_path / "stage" / "en-US" / "mozilla.adml").exists()


def test_find_policy_definitions(tmp_path):
    (tmp_path / "windows" / "admx" / "de-DE").mkdir(parents=True)
    (tmp_path / "windows" / "admx" / "brave.admx").write_text("x")
    (tmp_path / "mac").mkdir()
    assert admx.find_policy_definitions(tmp_path) == tmp_path / "windows" / "admx"
    with pytest.raises(admx.AdmxError):
        admx.find_policy_definitions(tmp_path / "mac")


def test_extract_zip(tmp_path):
    import zipfile
    good = tmp_path / "p.zip"
    with zipfile.ZipFile(good, "w") as z:
        z.writestr("windows/firefox.admx", "x")
        z.writestr("windows/de-DE/firefox.adml", "y")
    admx.extract(good, "zip", tmp_path / "out")
    assert (tmp_path / "out" / "windows" / "de-DE" / "firefox.adml").read_text() == "y"
    bad = tmp_path / "b.zip"
    with zipfile.ZipFile(bad, "w") as z:
        z.writestr("../../boese.admx", "x")
    with pytest.raises(admx.AdmxError):
        admx.extract(bad, "zip", tmp_path / "out2")
    (tmp_path / "kein.zip").write_bytes(b"nein")
    with pytest.raises(admx.AdmxError):
        admx.extract(tmp_path / "kein.zip", "zip", tmp_path / "out3")


def zip_bytes(files):
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


def test_admx_sync(tmp_path):
    msi = b"msi-inhalt"
    ff = zip_bytes({"windows/firefox.admx": "ff", "windows/mozilla.admx": "m",
                    "windows/de-DE/firefox.adml": "de", "windows/en-US/firefox.adml": "en"})
    tb = {"thunderbird.admx": b"tb", "en-US/thunderbird.adml": b"tb-en"}
    sha = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731
    downloads = {"https://download.microsoft.com/x.msi": msi, "https://github.com/mozilla/x.zip": ff}
    downloads.update({f"https://raw.githubusercontent.com/t/{k}": v for k, v in tb.items()})
    sources = {
        "windows": {"default": "26H2", "admx": "windows.admx", "versions": {"26H2": {
            "url": "https://download.microsoft.com/x.msi", "sha256": sha(msi), "format": "msi"}}},
        "firefox": {"default": "8.4", "admx": "firefox.admx", "versions": {"8.4": {
            "url": "https://github.com/mozilla/x.zip", "sha256": sha(ff), "format": "zip"}}},
        "thunderbird": {"default": "159", "admx": "thunderbird.admx", "versions": {"159": {
            "format": "files", "files": [{"path": k, "url": f"https://raw.githubusercontent.com/t/{k}",
                                          "sha256": sha(v)} for k, v in tb.items()]}}}}
    conf = {"realm": "ad.muster.de", "auth_file": "/etc/samba/havora-gpo.auth",
            "admx": {"enabled": None, "windows": "auto", "languages": ["de-DE", "en-US"]}}
    sysvol = tmp_path / "sysvol"
    central = sysvol / "ad.muster.de" / "Policies" / "PolicyDefinitions"
    work = tmp_path / "work"
    work.mkdir()
    calls = []

    def run(argv, **kw):
        calls.append(argv)
        if argv[0] == admx.MSIEXTRACT:
            fake_msi(Path(argv[2]))
        else:
            # admxload: Inhalt von stage-<zufall> (Container-Pfad) in den Central Store
            import shutil
            arg = [a for a in argv if a.startswith("--admx-dir=")][0].split("=", 1)[1]
            shutil.copytree(Path(str(work) + arg.removeprefix(admx.WORK_IN_CONTAINER)), central,
                            dirs_exist_ok=True)

        class R:
            returncode, stdout, stderr = 0, "", ""
        return R()

    def opener(req, timeout):
        return io.BytesIO(downloads[req.full_url])

    state = tmp_path / "state.json"
    root_work = tmp_path / "rootwork"
    kw = dict(run=run, opener=opener, log=lambda *_: None, state_path=state, work=work, sysvol=sysvol,
              root_work=root_work)
    # Ohne Zustimmung: nichts geladen, Mozilla wartet auf die Windows-Vorlagen
    assert admx.sync(conf, sources, **kw) == 0 and calls == []
    text = admx.status(state)
    assert text.startswith('0 "Identity_ADMX"') and "Firefox wartet" in text and "Zustimmung fehlt" in text
    # Zustimmung: Windows zuerst, dann Firefox und Thunderbird
    conf["admx"]["enabled"] = True
    assert admx.sync(conf, sources, **kw) == 0
    loads = [c for c in calls if c[1:4] == ["samba-tool", "gpo", "admxload"]]
    assert len(loads) == 3 and loads[0][4].startswith("--admx-dir=/var/cache/samba/havora-admx/stage-")
    # Download und Entpacken nur im root-Verzeichnis, im Cache bleibt nichts
    assert list(work.iterdir()) == [] and (root_work.stat().st_mode & 0o777) == 0o700
    saved = json.loads(state.read_text())
    assert saved["windows"]["version"] == "26H2" and saved["firefox"]["version"] == "8.4"
    assert saved["thunderbird"]["missing_languages"] == ["de-DE"]
    assert (central / "firefox.admx").exists() and (central / "de-DE" / "thunderbird.adml").read_bytes() == b"tb-en"
    text = admx.status(state)
    assert text.startswith('0 "Identity_ADMX"') and "Windows 26H2" in text and "Thunderbird 159 (ohne de-DE)" in text
    calls.clear()
    assert admx.sync(conf, sources, **kw) == 0 and calls == []
    # Falsche Prüfsumme: verworfen, Fehler im Status, die übrigen bleiben
    sources["firefox"]["versions"]["8.4"]["sha256"] = "0" * 64
    saved["firefox"]["sha256"] = "x"
    state.write_text(json.dumps(saved))
    assert admx.sync(conf, sources, **kw) == 1
    assert admx.status(state).startswith("1 ") and "SHA-256" in admx.status(state)
    assert not list((root_work / "download").glob("*.part"))
    # Ergebnis von 0.28 (nur Windows) bleibt lesbar
    state.write_text(json.dumps({"wanted": {"source": "windows", "version": "26H2", "sha256": sha(msi),
                                            "languages": ["de-DE"]},
                                 "windows": {"version": "26H2", "sha256": sha(msi), "languages": ["de-DE"]}}))
    assert admx.status(state).startswith('0 "Identity_ADMX" - im Central Store: Windows 26H2')


def test_sysvol_traversable():
    """smbd greift als Nutzer-UID auf sysvol zu: /var/lib/samba (Dataset identity/lib) braucht o+x."""
    text = (ROOT / "module" / "quadlet" / "havora-identity-samba.container").read_text()
    service = text[text.index("[Service]"):]
    assert "ExecStartPre=chmod o+x %h/lib" in service


def test_admx_erste_pruefung_per_apply(tmp_path):
    """hooks.apply stößt die erste ADMX-Prüfung an, solange es kein Ergebnis gibt (sonst UNKNOWN bis zum Timer)."""
    hook = META["hooks"]["apply"]
    script = ROOT / "module" / hook["run"]
    assert script.is_file() and os.access(script, os.X_OK)
    # Gemeinsamer Hook (ab 0.55.0, mit dem Verzeichnis von ADR 0052) ruft admx-first
    assert "admx-first" in script.read_text()
    assert "systemctl start --no-block havora-identity-admx.service" in \
        (ROOT / "module" / "scripts" / "admx-first").read_text()
    # Bedingung zeigt auf die Ergebnisdatei von scripts/admx
    assert f"'{str(admx.STATE).removeprefix('/srv/hv/identity')}'" in hook["when"]
    e = jinja2.Environment(undefined=jinja2.StrictUndefined)
    # Baum OU=Havora gemeldet, Gruppen umgezogen (Vermerk von directory sync): nur noch die ADMX-Bedingung zählt
    refreshed = "/var/lib/havora-identity/directory-refresh.json"
    e.globals.update(home=str(tmp_path), exists=lambda p: p == refreshed or Path(p).exists(),
                     directory_layout="havora")
    when = e.compile_expression(hook["when"])
    assert when()
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "havora-admx.json").write_text("{}")
    assert not when()
    assert admx.status(tmp_path / "fehlt.json").startswith("3 ")


def test_admx_main_waits_for_samba_cache(tmp_path, monkeypatch, capsys):
    """VM-Test 2026-11-05: admx lief vor dem Provisioning und legte cache/ als root an;
    smbd scheiterte danach (failed to setup profiling). Ohne cache/ nichts anlegen."""
    conf = tmp_path / "gpo.json"
    conf.write_text("{}")
    sources = tmp_path / "sources.json"
    sources.write_text("{}")
    monkeypatch.setattr(admx, "CONF", conf)
    monkeypatch.setattr(admx, "SOURCES", sources)
    monkeypatch.setattr(admx, "WORK", tmp_path / "cache" / "havora-admx")
    monkeypatch.setattr(admx, "ROOT_WORK", tmp_path / "rootwork" / "admx")
    monkeypatch.setattr(admx, "sync", lambda *a, **kw: 0)
    assert admx.main(["admx", "sync"]) == 0
    assert not (tmp_path / "cache").exists() and not (tmp_path / "rootwork").exists()
    assert "Samba noch nicht eingerichtet" in capsys.readouterr().out
    (tmp_path / "cache").mkdir()
    assert admx.main(["admx", "sync"]) == 0
    # Arbeitsverzeichnis nur für root; im Cache von hv-identity legt main nichts an
    assert (admx.ROOT_WORK.stat().st_mode & 0o777) == 0o700
    assert list((tmp_path / "cache").iterdir()) == []


def test_authelia_wartet_auf_uhr():
    """Authelia bricht bei falscher Uhr ab: vorher auf chrony warten (ohne Abbruch), danach Restart=on-failure."""
    text = (ROOT / "module" / "quadlet" / "havora-identity-authelia.container").read_text()
    service = text[text.index("[Service]"):]
    first = [line for line in service.splitlines() if line.startswith("ExecStartPre=")][0]
    assert first.startswith("ExecStartPre=-chronyc waitsync ")
    assert "Restart=on-failure" in service and "RestartSec=10s" in service


# --- Angriffe über Symlinks (havora.safefs): gpo und admx laufen als root
# (Timer/Path-Units) und schreiben in /srv/hv/identity (hv-identity). Nur als
# root aussagekräftig (CI-Container).
ATTACKER = 65534  # nobody
needs_root = pytest.mark.skipif(os.geteuid() != 0, reason="Angriffstest braucht root (Container)")


def identity_home(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    os.chown(home, ATTACKER, ATTACKER)
    victim = tmp_path / "victim"
    victim.write_text("GEHEIM")
    return home, victim


def intact(v):
    st = v.stat()
    return v.read_text() == "GEHEIM" and (st.st_uid, st.st_mode & 0o777) == (0, 0o644)


@needs_root
@pytest.mark.parametrize("module", ["gpo", "admx"])
def test_save_state_symlink_tmp(tmp_path, module):
    home, victim = identity_home(tmp_path)
    state = home / "state.json"
    (home / "state.json.tmp").symlink_to(victim)
    mod = gpo if module == "gpo" else admx
    mod.save_state({"gpos": [], "errors": []} if module == "gpo" else {"sources": {}}, state)
    assert intact(victim)
    assert json.loads(state.read_text())


@needs_root
def test_put_file_symlink_work(tmp_path):
    home, victim = identity_home(tmp_path)
    (home / "work").symlink_to(tmp_path)
    samba = gpo.Samba({"realm": "ad.muster.de", "domain_dn": "DC=x", "auth_file": "a"},
                      run=lambda *a, **k: None, exec_path="exec", sysvol=tmp_path / "sysvol", work=home / "work")
    with pytest.raises(Exception, match="Symlink"):
        samba.put_file("{1}", ("victim",), b"x")
    assert intact(victim)


# --- admx-Arbeitsverzeichnis: Download, msiextract und stage als root nur in
# einem root-eigenen Verzeichnis (ROOT_WORK); in den Cache von hv-identity
# (für den Container des DC) kommt nur das Ergebnis, über havora.safefs.

def admx_attack_setup(tmp_path, monkeypatch):
    """Home von hv-identity (uid 65534) mit cache/, Opfer-Verzeichnis von root, Quellen nur Firefox (zip)."""
    home, victim = identity_home(tmp_path)
    cache = home / "cache"
    cache.mkdir()
    os.chown(cache, ATTACKER, ATTACKER)
    lib = home / "lib"
    lib.mkdir()
    os.chown(lib, ATTACKER, ATTACKER)
    victim_dir = tmp_path / "etc"
    victim_dir.mkdir()
    (victim_dir / "shadow").write_text("GEHEIM")
    root_work = tmp_path / "rootwork"
    monkeypatch.setattr(admx, "ROOT_WORK", root_work, raising=False)
    ff = zip_bytes({"windows/firefox.admx": "ff", "windows/de-DE/firefox.adml": "de",
                    "windows/en-US/firefox.adml": "en"})
    sources = {"firefox": {"default": "8.4", "admx": "firefox.admx", "versions": {"8.4": {
        "url": "https://github.com/mozilla/x.zip", "sha256": hashlib.sha256(ff).hexdigest(), "format": "zip"}}}}
    conf = {"realm": "ad.muster.de", "auth_file": "/etc/samba/havora-gpo.auth", "admx": {"enabled": None}}
    sysvol = tmp_path / "sysvol"
    central = sysvol / "ad.muster.de" / "Policies" / "PolicyDefinitions"
    central.mkdir(parents=True)
    (central / "windows.admx").write_text("win")
    work = cache / "havora-admx"
    loaded = []

    def run(argv, **kw):
        # admxload: Verzeichnis im Container auf den Host abbilden, Inhalt merken
        arg = [a for a in argv if a.startswith("--admx-dir=")][0].split("=", 1)[1]
        host = Path(str(work) + arg.removeprefix(admx.WORK_IN_CONTAINER))
        loaded.append(sorted(str(p.relative_to(host)) for p in host.rglob("*")))

        class R:
            returncode, stdout, stderr = 0, "", ""
        return R()

    kw = dict(run=run, opener=lambda req, timeout: io.BytesIO(ff), log=lambda *_: None,
              state_path=lib / "havora-admx.json", work=work, sysvol=sysvol)
    return conf, sources, kw, victim_dir, loaded


def tree(path):
    return sorted((str(p.relative_to(path)), p.is_symlink() or p.read_bytes()) if not p.is_dir() else
                  (str(p.relative_to(path)), "dir") for p in path.rglob("*"))


@needs_root
def test_admx_cache_symlink(tmp_path, monkeypatch):
    """hv-identity ersetzt cache/havora-admx durch einen Symlink: nichts landet im Ziel."""
    conf, sources, kw, victim_dir, loaded = admx_attack_setup(tmp_path, monkeypatch)
    before = tree(victim_dir)
    kw["work"].symlink_to(victim_dir)
    assert admx.sync(conf, sources, **kw) == 1
    assert tree(victim_dir) == before and loaded == []
    assert "Symlink" in json.loads(kw["state_path"].read_text())["errors"]["firefox"]["text"]


@needs_root
def test_admx_cache_entries_symlink(tmp_path, monkeypatch):
    """Eigenes cache/havora-admx von hv-identity mit download/ und stage/ als Symlink: werden ersetzt, nicht verfolgt."""
    conf, sources, kw, victim_dir, loaded = admx_attack_setup(tmp_path, monkeypatch)
    before = tree(victim_dir)
    work = kw["work"]
    work.mkdir()
    for name in ("download", "stage", "stage-0", "extract-x"):
        (work / name).symlink_to(victim_dir)
    os.chown(work, ATTACKER, ATTACKER)
    assert admx.sync(conf, sources, **kw) == 0
    assert tree(victim_dir) == before
    # admxload sah nur das Ergebnis (ADMX, Sprachen), nichts vom Download
    assert loaded == [["de-DE", "de-DE/firefox.adml", "en-US", "en-US/firefox.adml", "firefox.admx"]]
    # aufgeräumt: keine Reste im Cache, Download und Entpacken nur im root-Verzeichnis
    assert list(work.iterdir()) == []
    st = admx.ROOT_WORK.stat()
    assert (st.st_uid, st.st_mode & 0o777) == (0, 0o700)


@needs_root
def test_admx_cache_hardlink(tmp_path, monkeypatch):
    """Harter Link auf eine Datei von root in den Resten: wird entfernt, die Datei bleibt unverändert."""
    conf, sources, kw, victim_dir, loaded = admx_attack_setup(tmp_path, monkeypatch)
    work = kw["work"]
    (work / "download").mkdir(parents=True)
    victim = victim_dir / "shadow"
    os.link(victim, work / "download" / "firefox.admx")
    os.link(victim, work / "firefox.admx")
    for p in (work, work / "download"):
        os.chown(p, ATTACKER, ATTACKER)
    assert admx.sync(conf, sources, **kw) == 0
    st = victim.stat()
    assert victim.read_text() == "GEHEIM" and (st.st_uid, st.st_mode & 0o777) == (0, 0o644)
    assert loaded and not (work / "download").exists()


@needs_root
def test_admx_stage_published_root_only(tmp_path, monkeypatch):
    """Das Ergebnis im Cache gehört root, lesbar für den Container; während admxload nicht beschreibbar."""
    conf, sources, kw, victim_dir, loaded = admx_attack_setup(tmp_path, monkeypatch)
    work = kw["work"]
    seen = []
    inner = kw["run"]

    def run(argv, **k):
        arg = [a for a in argv if a.startswith("--admx-dir=")][0].split("=", 1)[1]
        host = Path(str(work) + arg.removeprefix(admx.WORK_IN_CONTAINER))
        seen.extend((p.stat().st_uid, p.stat().st_mode & 0o777, p.is_dir()) for p in [host, *host.rglob("*")])
        return inner(argv, **k)

    kw["run"] = run
    assert admx.sync(conf, sources, **kw) == 0
    assert seen and all(uid == 0 and mode == (0o755 if d else 0o644) for uid, mode, d in seen)


@needs_root
def test_admx_state_symlink(tmp_path, monkeypatch):
    """Ergebnisdatei als Symlink auf eine Datei von root: nicht gelesen, ersetzt."""
    conf, sources, kw, victim_dir, loaded = admx_attack_setup(tmp_path, monkeypatch)
    victim = victim_dir / "shadow"
    victim.write_text('{"firefox": {"version": "8.4"}}')
    kw["state_path"].symlink_to(victim)
    assert admx.status(kw["state_path"]).startswith("1 ")
    assert admx.sync(conf, sources, **kw) == 0
    assert victim.read_text() == '{"firefox": {"version": "8.4"}}'
    assert not kw["state_path"].is_symlink() and loaded


@needs_root
def test_admx_state_foreign_owner(tmp_path, monkeypatch):
    """Ergebnisdatei von hv-identity (nicht root): nicht übernommen (sonst gälte eine Quelle als installiert)."""
    conf, sources, kw, victim_dir, loaded = admx_attack_setup(tmp_path, monkeypatch)
    state = kw["state_path"]
    state.write_text(json.dumps({"firefox": {"version": "8.4", "sha256": sources["firefox"]["versions"]["8.4"]["sha256"],
                                             "languages": ["de-DE", "en-US"]}}))
    os.chown(state, ATTACKER, ATTACKER)
    (kw["sysvol"] / "ad.muster.de" / "Policies" / "PolicyDefinitions" / "firefox.admx").write_text("ff")
    assert admx.sync(conf, sources, **kw) == 0
    assert loaded and state.stat().st_uid == 0


def test_admx_service_cache_directory():
    """Arbeitsverzeichnis von admx unter /var/cache/havora-identity (systemd legt es root-eigen an)."""
    text = (ROOT / "debian" / "havora-identity.havora-identity-admx.service").read_text()
    assert "CacheDirectory=havora-identity" in text and "CacheDirectoryMode=0700" in text
    assert str(admx.ROOT_WORK).startswith("/var/cache/havora-identity/")


@needs_root
def test_drive_state_symlink(tmp_path):
    """gpo-drives.json liegt unter /srv/hv/identity (hv-identity): ein Symlink dort wird weder
    gelesen noch beim Schreiben verfolgt."""
    home, victim = identity_home(tmp_path)
    state = home / "gpo-drives.json"
    state.symlink_to(victim)
    assert gpo.load_drive_state(state) == {}
    gpo.save_drive_state({"files-drives": {"P": 1}}, state)
    assert intact(victim)
    assert not state.is_symlink() and json.loads(state.read_text()) == {"files-drives": {"P": 1}}
