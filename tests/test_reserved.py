"""scripts/reserved: Platzhalter für reservierte Namen (gemockt), Suche und Statuszeile."""
import base64
import importlib.machinery
import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DOMAIN = "DC=ad,DC=muster,DC=de"
OU = f"OU=Havora-System,{DOMAIN}"


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(ROOT / path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


reserved = load("reserved", "module/scripts/reserved")

CONFIG = {"prefixes": ["havora-"], "names": ["havora"], "ou": "Havora-System",
          "accounts": [{"name": "havora-admin", "module": "mail", "kind": "lokal"},
                       {"name": "havora-sso-issuer", "module": "mail", "kind": "lokal"},
                       {"name": "havora-smtp-identity", "module": "identity", "kind": "smtp"},
                       {"name": "havora-adressbuch", "module": "mail", "kind": "ad"}]}


# --- Regeln -----------------------------------------------------------------

@pytest.mark.parametrize("attribute, value, rule", [
    ("sAMAccountName", "havora-admin", "havora-*"),
    ("sAMAccountName", "Havora-Test", "havora-*"),
    ("sAMAccountName", "HAVORA", "havora"),
    ("sAMAccountName", "havora-pc$", "havora-*"),
    ("userPrincipalName", "havora-x@ad.muster.de", "havora-*"),
    ("mail", "havora-x@muster.de", "havora-*"),
    ("mail", "Havora@muster.de", "havora"),
    ("proxyAddresses", "smtp:HAVORA-x@muster.de", "havora-*"),
    ("proxyAddresses", "SMTP:havora-x@muster.de", "havora-*"),
    ("proxyAddresses", "x500:havora-x", None),
    ("sAMAccountName", "havorax", None),
    ("sAMAccountName", "max", None),
    ("mail", "max.havora-fan@muster.de", None),
    ("mail", "max@havora-it.de", None),
])
def test_reserved_hit(attribute, value, rule):
    assert reserved.reserved_hit(attribute, value, ["havora-"], ["havora"]) == rule


def test_dn_within():
    assert reserved.dn_within(f"CN=havora-admin,ou=havora-system, {DOMAIN.lower()}", OU)
    assert reserved.dn_within(OU, OU)
    assert not reserved.dn_within(f"CN=havora-admin,CN=Users,{DOMAIN}", OU)
    assert not reserved.dn_within("CN=x,OU=Havora-System,DC=andere,DC=de", OU)


def test_denied_rights():
    assert reserved.denied("O:DAG:DAD:AI(D;;SDDTSWWPCR;;;WD)(A;;RP;;;AU)S:AI(AU;SA;WP;;;WD)", "WPSWCRSDDT")
    assert reserved.denied("D:(D;;SD;;;WD)(D;;DT;;;S-1-1-0)", "SDDT")
    assert reserved.denied("D:(D;;0x50040;;;WD)", "SDDT")
    # nur für andere bzw. nur vererbt bzw. für ein Attribut: zählt nicht
    assert not reserved.denied("D:(D;;SDDT;;;AU)", "SDDT")
    assert not reserved.denied("D:(D;CIIO;SDDT;;;WD)", "SDDT")
    assert not reserved.denied("D:(D;;WP;bf967a68-0de6-11d0-a285-00aa003049e2;;WD)", "WP")
    # SACL zählt nicht
    assert not reserved.denied("D:(A;;RP;;;AU)S:(D;;SDDT;;;WD)", "SDDT")


def test_ldap_filter_and_ldif():
    f = reserved.ldap_filter(CONFIG)
    assert f.startswith("(|") and "(proxyAddresses=smtp:havora-*)" in f and "(sAMAccountName=havora*)" in f
    encoded = base64.b64encode("Ärger havora-ü@muster.de".encode()).decode()
    text = (f"# record 1\ndn: CN=Max,CN=Users,{DOMAIN}\nsAMAccountName: max\nmail:: {encoded}\n"
            "proxyAddresses: smtp:a@muster.de\nproxyAddresses: SMTP:havora-lang\n e@muster.de\n\n"
            "# returned 1 records\n")
    (entry,) = reserved.parse_ldif(text)
    assert entry["dn"] == [f"CN=Max,CN=Users,{DOMAIN}"]
    assert entry["mail"] == ["Ärger havora-ü@muster.de"]
    assert entry["proxyaddresses"] == ["smtp:a@muster.de", "SMTP:havora-lange@muster.de"]


# --- apply (Ebene 1) ---------------------------------------------------------

class FakeAD:
    """sam.ldb im Speicher: OU, Konten {name: [dn, uac]}, SDDL je DN."""

    def __init__(self, ou=False):
        self.objects = {OU} if ou else set()
        self.accounts, self.acl, self.calls = {}, {}, []
        self.fail = set()
        # Mitglieder von havora-service-accounts; Schreibweise je Konto
        self.service, self.names = set(), {}
        self.group_dn = f"CN=havora-service-accounts,CN=Users,{DOMAIN}"

    def domain_dn(self):
        return DOMAIN

    def exists(self, dn):
        return dn in self.objects

    def account(self, name):
        found = self.accounts.get(name.lower())
        return tuple(found) if found else None

    def create_ou(self, ou, description):
        self.calls.append(("create_ou", ou))
        self.objects.add(f"OU={ou},{DOMAIN}")

    def create_placeholder(self, name, ou, description):
        self.calls.append(("create", name))
        if name in self.fail:
            raise RuntimeError("samba-tool user: Name zu lang")
        assert "Platzhalter" in description
        # samba-tool user add legt das Konto aktiv an (ou ohne Domänenteil)
        self.accounts[name.lower()] = [f"CN={name},{ou},{DOMAIN}", 512]

    def disable(self, name):
        self.calls.append(("disable", name))
        self.accounts[name.lower()][1] |= 2

    def sddl(self, dn):
        return "O:DAG:DAD:AI" + self.acl.get(dn, "(A;;RP;;;AU)")

    def add_ace(self, dn, ace):
        self.calls.append(("ace", dn, ace))
        self.acl[dn] = ace + self.acl.get(dn, "(A;;RP;;;AU)")

    def service_accounts(self, group_dn, names):
        assert group_dn == self.group_dn
        self.calls.append(("search", tuple(names)))
        return [(dn, name) for key, (dn, _) in self.accounts.items()
                for name in [self.names.get(key, key)]
                if key in self.service or key == "havora-authelia" or key.startswith("havora-ldap-")
                or key in [n.lower() for n in names]]

    def move(self, name, parent_dn):
        self.calls.append(("move", name, parent_dn))
        entry = self.accounts[name.lower()]
        entry[0] = f"{entry[0].split(',', 1)[0]},{parent_dn}"


def test_apply_creates_ou_placeholders_and_protection():
    ad = FakeAD()
    messages = reserved.apply(CONFIG, ad)
    assert ("create_ou", "Havora-System") in ad.calls
    assert ("ace", OU, "(D;;DCSDDT;;;WD)") in ad.calls
    for name in ("havora-admin", "havora-sso-issuer", "havora-smtp-identity"):
        dn, uac = ad.accounts[name]
        assert dn == f"CN={name},{OU}" and uac & 2
        assert ("ace", dn, "(D;;WPSWCRSDDT;;;WD)") in ad.calls
    assert "havora-adressbuch" not in ad.accounts  # ad_accounts: kein Platzhalter
    assert f"OU {OU} angelegt" in messages
    assert "Platzhalter havora-admin angelegt" in messages


def test_apply_uses_base_dn_from_config():
    ad = FakeAD()
    ad.domain_dn = None  # nicht gefragt
    reserved.apply({**CONFIG, "base_dn": DOMAIN}, ad)
    assert ad.accounts["havora-admin"][0] == f"CN=havora-admin,{OU}"


def test_apply_idempotent():
    ad = FakeAD()
    reserved.apply(CONFIG, ad)
    ad.calls.clear()
    assert reserved.apply(CONFIG, ad) == []
    assert ad.calls == []


def test_apply_reenables_nothing_but_disables_again():
    ad = FakeAD()
    reserved.apply(CONFIG, ad)
    ad.accounts["havora-admin"][1] = 512  # jemand hat den Platzhalter aktiviert
    ad.calls.clear()
    assert reserved.apply(CONFIG, ad) == ["Platzhalter havora-admin deaktiviert"]


def test_apply_name_taken_outside_ou():
    """Ein schon vergebener Name bekommt keinen Platzhalter und wird nicht angefasst."""
    ad = FakeAD(ou=True)
    ad.accounts["havora-admin"] = [f"CN=havora-admin,CN=Users,{DOMAIN}", 512]
    messages = reserved.apply(CONFIG, ad)
    assert any(m.startswith("WARNUNG havora-admin ist schon vergeben") for m in messages)
    assert ad.accounts["havora-admin"][1] == 512
    assert not [c for c in ad.calls if c[0] in ("disable", "create") and c[1] == "havora-admin"]
    assert not [c for c in ad.calls if c[0] == "ace" and "CN=Users" in c[1]]


def test_apply_failure_is_warning():
    ad = FakeAD()
    ad.fail.add("havora-smtp-identity")
    messages = reserved.apply(CONFIG, ad)
    assert any(m.startswith("WARNUNG Platzhalter havora-smtp-identity nicht angelegt") for m in messages)
    assert "havora-sso-issuer" in ad.accounts


# --- move: Dienstkonten in die OU -------------------------------------------

def users(ad, *names, ou="CN=Users"):
    for name in names:
        ad.accounts[name.lower()] = [f"CN={name},{ou},{DOMAIN}", 512]
        ad.names[name.lower()] = name


def test_move_service_accounts_into_ou():
    """Upgrade: havora-authelia, havora-ldap-*, ad_accounts und Gruppenmitglieder ziehen um."""
    ad = FakeAD()
    users(ad, "havora-authelia", "havora-ldap-mail", "havora-ldap-alt", "havora-adressbuch", "havora-belege",
          "Max", "anna")
    ad.service |= {"havora-belege", "anna"}   # anna: fremdes Konto in der Gruppe
    messages = reserved.move(CONFIG, ad)
    assert ("create_ou", "Havora-System") in ad.calls
    assert ("ace", OU, "(D;;DCSDDT;;;WD)") in ad.calls
    assert ("search", ("havora-adressbuch",)) in ad.calls
    moved = sorted(c[1] for c in ad.calls if c[0] == "move")
    assert moved == ["havora-adressbuch", "havora-authelia", "havora-belege", "havora-ldap-alt", "havora-ldap-mail"]
    assert all(c[2] == OU for c in ad.calls if c[0] == "move")
    for name in moved:
        assert ad.accounts[name][0] == f"CN={name},{OU}"
    assert ad.accounts["max"][0] == f"CN=Max,CN=Users,{DOMAIN}"
    assert ad.accounts["anna"][0] == f"CN=anna,CN=Users,{DOMAIN}"
    assert (f"Dienstkonto havora-authelia nach {OU} verschoben (vorher CN=havora-authelia,CN=Users,{DOMAIN})"
            in messages)
    # Nichts am Konto selbst geändert (ACEs ziehen mit um)
    assert not [c for c in ad.calls if c[0] in ("ace", "disable") and "CN=havora-" in c[1]]


def test_move_idempotent_and_fresh_install():
    ad = FakeAD(ou=True)
    users(ad, "havora-authelia", "havora-ldap-mail", ou="OU=Havora-System")
    ad.acl[OU] = "(D;;DCSDDT;;;WD)"
    assert reserved.move(CONFIG, ad) == []
    assert not [c for c in ad.calls if c[0] in ("move", "create_ou", "ace")]


def test_move_from_other_ou_and_case():
    ad = FakeAD(ou=True)
    users(ad, "Havora-Authelia", ou="OU=Alt,OU=Firma")
    ad.acl[OU] = "(D;;DCSDDT;;;WD)"
    assert reserved.move(CONFIG, ad) == [f"Dienstkonto Havora-Authelia nach {OU} verschoben "
                                         f"(vorher CN=Havora-Authelia,OU=Alt,OU=Firma,{DOMAIN})"]


def test_move_failure_raises():
    ad = FakeAD(ou=True)
    users(ad, "havora-authelia")

    def broken(name, parent_dn):
        raise RuntimeError("samba-tool user: insufficient access")
    ad.move = broken
    with pytest.raises(RuntimeError):
        reserved.move(CONFIG, ad)


def test_samba_tool_commands():
    calls = []

    def run(args, **kwargs):
        calls.append(args)
        out = ""
        if args[0] == "ldbsearch" and "-s" in args:
            out = f"dn: \ndefaultNamingContext: {DOMAIN}\n"
        elif args[0] == "ldbsearch":
            out = f"dn: CN=havora-admin,{OU}\nuserAccountControl: 514\n"
        return subprocess.CompletedProcess(args, 0, out, "")
    ad = reserved.SambaTool(run)
    assert ad.domain_dn() == DOMAIN
    assert ad.account("havora-admin") == (f"CN=havora-admin,{OU}", 514)
    ad.create_placeholder("havora-admin", "OU=Havora-System", "Havora: Platzhalter")
    assert calls[-1][:6] == ["samba-tool", "user", "add", "havora-admin", "--random-password",
                             "--userou=OU=Havora-System"]
    ad.add_ace(OU, "(D;;DCSDDT;;;WD)")
    assert calls[-1][:5] == ["samba-tool", "dsacl", "set", f"--objectdn={OU}", "--sddl=(D;;DCSDDT;;;WD)"]
    ad.move("havora-authelia", OU)
    assert calls[-1] == ["samba-tool", "user", "move", "havora-authelia", OU, "-H", reserved.SAM]
    ad.service_accounts(f"CN=havora-service-accounts,CN=Users,{DOMAIN}", ["havora-adressbuch", "a*b"])
    expr = calls[-1][3]
    assert calls[-1][:3] == ["ldbsearch", "-H", reserved.SAM] and calls[-1][4] == "sAMAccountName"
    assert expr == ("(&(objectClass=user)(!(objectClass=computer))(|"
                    f"(memberOf=CN=havora-service-accounts,CN=Users,{DOMAIN})(sAMAccountName=havora-authelia)"
                    "(sAMAccountName=havora-ldap-*)(sAMAccountName=havora-adressbuch)(sAMAccountName=a\\2ab)))")


# --- scan und status (Ebene 3) ----------------------------------------------

def ldif(*entries):
    out = []
    for dn, attrs in entries:
        out.append(f"dn: {dn}")
        for key, values in attrs.items():
            out += [f"{key}: {v}" for v in values]
        out.append("")
    return "\n".join(out)


ENTRIES = ldif(
    # Platzhalter in der OU: in Ordnung
    (f"CN=havora-admin,{OU}", {"objectClass": ["user"], "sAMAccountName": ["havora-admin"]}),
    # Dienstkonten der Module (Gruppe havora-service-accounts): in Ordnung
    (f"CN=havora-authelia,CN=Users,{DOMAIN}", {"objectClass": ["user"], "sAMAccountName": ["havora-authelia"],
                                               "memberOf": [f"CN=havora-service-accounts,CN=Users,{DOMAIN}"]}),
    # Dienstkonto eines Moduls (ad_accounts), nicht in havora-service-accounts
    (f"CN=havora-adressbuch,CN=Users,{DOMAIN}", {"objectClass": ["user"], "sAMAccountName": ["havora-adressbuch"],
                                                 "mail": ["adressbuch@muster.de"]}),
    # Gruppen der Module: Name in Ordnung
    (f"CN=havora-meet-users,CN=Users,{DOMAIN}", {"objectClass": ["top", "group"],
                                                 "sAMAccountName": ["havora-meet-users"]}),
    # Fremd: Nutzer mit reserviertem Namen, Nutzer mit reservierter Adresse
    (f"CN=Havora-Test,CN=Users,{DOMAIN}", {"objectClass": ["user"], "sAMAccountName": ["Havora-Test"]}),
    (f"CN=Max,CN=Users,{DOMAIN}", {"objectClass": ["user"], "sAMAccountName": ["max"],
                                   "mail": ["havora-x@muster.de"]}),
    # Gruppe mit reservierter Adresse
    (f"CN=Team,CN=Users,{DOMAIN}", {"objectClass": ["group"], "sAMAccountName": ["team"],
                                    "proxyAddresses": ["smtp:havora-team@muster.de"]}),
    # Treffer der groben Suche, aber nicht reserviert
    (f"CN=Havorax,CN=Users,{DOMAIN}", {"objectClass": ["user"], "sAMAccountName": ["havorax"]}),
)


def fake_run(entries=ENTRIES, code=0):
    def run(args, **kwargs):
        assert args[:4] == [reserved.SAMBA_EXEC, "ldbsearch", "-H", reserved.SAM]
        if "-s" in args:
            return subprocess.CompletedProcess(args, 0, f"dn: \ndefaultNamingContext: {DOMAIN}\n", "")
        return subprocess.CompletedProcess(args, code, entries, "kaputt")
    return run


def test_scan_findings(tmp_path, capsys):
    state = tmp_path / "reserved.json"
    found = reserved.scan(CONFIG, fake_run(), state, now=lambda: 1000)
    assert [(f["dn"].split(",")[0], f["attribute"], f["value"]) for f in found] == [
        ("CN=Havora-Test", "samaccountname", "Havora-Test"),
        ("CN=Max", "mail", "havora-x@muster.de"),
        ("CN=Team", "proxyaddresses", "smtp:havora-team@muster.de")]
    data = json.loads(state.read_text())
    assert data["time"] == 1000 and data["ou"] == OU and len(data["findings"]) == 3
    assert "KRITISCH CN=Max" in capsys.readouterr().out


def test_scan_ldbsearch_error(tmp_path):
    with pytest.raises(RuntimeError):
        reserved.scan(CONFIG, fake_run(code=1), tmp_path / "reserved.json")
    assert not (tmp_path / "reserved.json").exists()


def test_scan_main_before_provisioning_and_on_error(tmp_path, monkeypatch, capsys):
    """Ticket identity#102: vor der Provisionierung Exit 0, ein Fehler (Samba startet) Exit 1 ohne Traceback."""
    monkeypatch.setattr(reserved, "HOST_SAM", tmp_path / "sam.ldb")
    monkeypatch.setattr(reserved, "STATE", tmp_path / "reserved.json")
    assert reserved.main(["reserved", "scan", str(tmp_path / "fehlt.json")]) == 0
    assert "noch nicht provisioniert" in capsys.readouterr().out
    (tmp_path / "sam.ldb").write_text("")
    monkeypatch.setattr(reserved, "load_config", lambda path: CONFIG)

    def broken(config):
        raise RuntimeError('ldbsearch: Error: no container with name or ID "havora-identity-samba" found')
    monkeypatch.setattr(reserved, "scan", broken)
    assert reserved.main(["reserved", "scan"]) == 1
    assert "FEHLER reservierte Namen nicht geprüft: ldbsearch" in capsys.readouterr().err


def test_reserved_unit_retries_without_start_limit():
    import configparser
    unit = configparser.ConfigParser(strict=False, interpolation=None)
    unit.optionxform = str
    unit.read_string((ROOT / "debian" / "havora-identity.havora-identity-reserved.service").read_text())
    assert unit["Unit"]["StartLimitIntervalSec"] == "0" and unit["Service"]["Restart"] == "on-failure"


def test_units_reloaded_by_core():
    """E2E id102, core#225: geänderte Units liest der dpkg-Trigger von havora-host (ab 0.185.1)
    neu ein; der eigene daemon-reload im postinst entfällt."""
    import re
    control = (ROOT / "debian" / "control").read_text()
    for package in ("havora-core", "havora-host"):
        version = re.search(rf"{package} \(>= ([0-9.]+)\)", control).group(1)
        assert tuple(map(int, version.split("."))) >= (0, 185, 1), package
    postinst = ROOT / "debian" / "havora-identity.postinst"
    assert not postinst.exists() or "daemon-reload" not in postinst.read_text()


def test_status_lines(tmp_path):
    state = tmp_path / "reserved.json"
    assert reserved.status(state).startswith("3 \"Identity_Reservierte_Namen\" - noch nicht geprüft")
    reserved.scan(CONFIG, fake_run(ldif()), state, now=lambda: 1000)
    assert reserved.status(state, now=lambda: 1060) == \
        "0 \"Identity_Reservierte_Namen\" reserved_conflicts=0;;1 keine fremden Objekte mit reservierten Namen (havora-*)"
    assert reserved.status(state, now=lambda: 1000 + 3 * 3600).startswith(
        "1 \"Identity_Reservierte_Namen\" reserved_conflicts=0;;1 letzte Prüfung vor 180 min")
    reserved.scan(CONFIG, fake_run(), state, now=lambda: 1000)
    line = reserved.status(state, now=lambda: 1060)
    assert line.startswith("2 \"Identity_Reservierte_Namen\" reserved_conflicts=3;;1 3 Objekt(e)")
    assert f"CN=Max,CN=Users,{DOMAIN} (mail=havora-x@muster.de)" in line
    state.write_text("{")
    assert reserved.status(state).startswith("3 \"Identity_Reservierte_Namen\" - Ergebnis")


def test_status_line_format(tmp_path):
    """Zeile passt zu MODULE_LINE von havora-core (Zustand Dienst Metriken Text)."""
    import re
    state = tmp_path / "reserved.json"
    reserved.scan(CONFIG, fake_run(), state, now=lambda: 1000)
    assert re.match(r'^([0-3P]) "([^"]+)" (\S+)(?: (.*))?$', reserved.status(state, now=lambda: 1000))


def test_load_config_defaults(tmp_path):
    config = reserved.load_config(tmp_path / "fehlt.json")
    assert config["prefixes"] == ["havora-"] and config["ou"] == "Havora-System"
    (tmp_path / "r.json").write_text(json.dumps({**CONFIG, "prefixes": ["Havora-"]}))
    assert reserved.load_config(tmp_path / "r.json")["prefixes"] == ["havora-"]


def test_status_lines_match_havora_status_format(tmp_path):
    """Jede Zeile passt zum Format von havora status (havora-core MODULE_LINE: Dienst in Anführungszeichen)."""
    import re
    import time
    line_re = re.compile(r'^([0-3P]) "([^"]+)" (\S+)(?: (.*))?$')
    state = tmp_path / "reserved.json"
    assert line_re.match(reserved.status(state))
    state.write_text(json.dumps({"time": int(time.time()), "findings": []}))
    assert line_re.match(reserved.status(state))


# --- Baum OU=Havora (ADR 0052) ---------------------------------------------

NEW = {**CONFIG, "base_dn": DOMAIN, "ou_dn": f"OU=Reserved,OU=System,OU=Havora,{DOMAIN}",
       "service_ou_dn": f"OU=Service Accounts,OU=System,OU=Havora,{DOMAIN}",
       "system_ou_dn": f"OU=System,OU=Havora,{DOMAIN}",
       "service_group_dn": f"CN=havora-service-accounts,OU=Groups,OU=System,OU=Havora,{DOMAIN}"}


def test_new_tree_move_and_placeholders():
    """Neuer Baum: Dienstkonten nach Service Accounts, Platzhalter in Reserved; OUs und Schutz legt directory an."""
    ad = FakeAD()
    ad.objects |= {NEW["ou_dn"], NEW["service_ou_dn"]}
    ad.group_dn = NEW["service_group_dn"]
    users(ad, "havora-authelia")
    assert reserved.move(NEW, ad) == [f"Dienstkonto havora-authelia nach {NEW['service_ou_dn']} verschoben "
                                      f"(vorher CN=havora-authelia,CN=Users,{DOMAIN})"]
    reserved.apply(NEW, ad)
    assert ad.accounts["havora-admin"][0] == f"CN=havora-admin,{NEW['ou_dn']}"
    assert not [c for c in ad.calls if c[0] == "create_ou"]
    assert not [c for c in ad.calls if c[0] == "ace" and c[1] in (NEW["ou_dn"], NEW["service_ou_dn"])]


def test_new_tree_missing_ou_raises():
    with pytest.raises(RuntimeError, match="scripts/directory"):
        reserved.apply(NEW, FakeAD())


def test_findings_new_tree():
    entries = [{"dn": [f"CN=havora-admin,{NEW['ou_dn']}"], "samaccountname": ["havora-admin"]},
               {"dn": [f"CN=havora-x,OU=Users,OU=Havora,{DOMAIN}"], "samaccountname": ["havora-x"]},
               {"dn": [f"CN=havora-y,CN=Users,{DOMAIN}"], "samaccountname": ["havora-y"],
                "memberof": [NEW["service_group_dn"]]}]
    found = reserved.findings(entries, NEW, DOMAIN)
    assert [f["value"] for f in found] == ["havora-x"]


def test_findings_during_migration():
    """Zwischen dem Rendern der neuen DNs und dem Umzug (ADR 0052) liegen Havoras
    Objekte noch in OU=Havora-System, die Gruppe der Dienstkonten noch in CN=Users:
    kein Befund (den ausstehenden Umzug meldet Identity_Verzeichnis)."""
    legacy_group = f"CN=havora-service-accounts,CN=Users,{DOMAIN}"
    entries = [{"dn": [f"CN=havora-admin,OU=Havora-System,{DOMAIN}"], "samaccountname": ["havora-admin"],
                "userprincipalname": ["havora-admin@ad.muster.de"]},
               {"dn": [f"CN=havora-smtp-mail,OU=Server,OU=Havora-System,{DOMAIN}"],
                "samaccountname": ["havora-smtp-mail"]},
               {"dn": [f"CN=havora-ldap-z,CN=Users,{DOMAIN}"], "samaccountname": ["havora-ldap-z"],
                "memberof": [legacy_group]},
               {"dn": [f"CN=havora-x,CN=Users,{DOMAIN}"], "samaccountname": ["havora-x"]}]
    found = reserved.findings(entries, NEW, DOMAIN)
    assert [f["value"] for f in found] == ["havora-x"]
