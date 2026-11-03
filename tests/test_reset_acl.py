"""scripts/reset-acl: Reset-Recht für Authelia nur an normalen Konten, Admins und Dienstkonten mit Deny-ACE."""
import importlib.machinery
import importlib.util
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
loader = importlib.machinery.SourceFileLoader("reset_acl", str(ROOT / "module" / "scripts" / "reset-acl"))
spec = importlib.util.spec_from_loader("reset_acl", loader)
acl = importlib.util.module_from_spec(spec)
loader.exec_module(acl)

BASE = "DC=ad,DC=muster,DC=de"
DOM = "S-1-5-21-1-2-3"
AUTHELIA = f"{DOM}-1105"
ALLOW = f"(OA;CIIO;CR;{acl.RESET};{acl.USER_CLASS};{AUTHELIA})"
DENY = f"(OD;;CR;{acl.RESET};;{AUTHELIA})"


def dn(name, ou="CN=Users"):
    return f"CN={name},{ou},{BASE}"


class Fake:
    """ldbsearch und samba-tool dsacl auf einem kleinen AD im Speicher."""

    def __init__(self, invite=False):
        self.root_sd = "O:DAG:DAD:AI(A;;RPLCLORC;;;AU)"
        # name: (Gruppen, primaryGroupID, SID-RID, eigene ACEs)
        self.users = {
            "Administrator": (["Administrators", "Domain Admins"], 513, 500, ""),
            "krbtgt": (["Denied RODC Password Replication Group"], 513, 502, ""),
            "havora-authelia": (["havora-service-accounts"], 513, 1105, "(D;;WPSWCR;;;PS)"),
            "havora-ldap-mail": (["havora-service-accounts"], 513, 1106, ""),
            "admin.test": (["Domain Admins"], 513, 1107, ""),
            "anna": (["Buchhaltung"], 513, 1108, ""),
            "chef": (["IT-Leitung"], 513, 1109, ""),         # IT-Leitung ist Mitglied von Domain Admins
            "primär": ([], 512, 1110, ""),                  # primäre Gruppe Domain Admins
        }
        if invite:
            self.users["havora-invite"] = (["havora-service-accounts"], 513, 1111, "(D;;WPSWCR;;;PS)")
        self.uac = {}
        self.nested = {"IT-Leitung": "Domain Admins"}
        self.calls = []

    def groups_of(self, name):
        direct = self.users[name][0]
        return set(direct) | {self.nested[g] for g in direct if g in self.nested}

    def sd(self, name):
        return f"O:DAG:DUD:AI{self.users[name][3]}(A;;RPWP;;;DA)(OA;ID;CR;{acl.RESET};;{AUTHELIA})"

    def record(self, name, attrs):
        lines = [f"dn: {dn(name)}"]
        if "sAMAccountName" in attrs:
            lines.append(f"sAMAccountName: {name}")
        if "userAccountControl" in attrs:
            lines.append(f"userAccountControl: {self.uac.get(name, 512)}")
        if "objectSid" in attrs:
            lines.append(f"objectSid: {DOM}-{self.users[name][2]}")
        if "nTSecurityDescriptor" in attrs:
            sd = self.sd(name)
            # LDIF bricht lange Zeilen um
            lines.append(f"nTSecurityDescriptor: {sd[:60]}")
            lines += [" " + sd[i:i + 60] for i in range(60, len(sd), 60)]
        return "# record\n" + "\n".join(lines) + "\n\n"

    def __call__(self, cmd, **kw):
        if cmd[0] == "samba-tool":
            target = next(a.split("=", 1)[1] for a in cmd if a.startswith("--objectdn="))
            ace = next(a.split("=", 1)[1] for a in cmd if a.startswith("--sddl="))
            self.calls.append((cmd[2], target, ace))
            if target == BASE:
                self.root_sd += ace
            else:
                name = target.split(",")[0][3:]
                groups, primary, rid, aces = self.users[name]
                aces = aces + ace if cmd[2] == "set" else aces.replace(ace, "")
                self.users[name] = (groups, primary, rid, aces)
            return subprocess.CompletedProcess(cmd, 0, "", "")
        expr = next(a for a in cmd[3:] if a.startswith("("))
        attrs = cmd[cmd.index(expr) + 1:]
        out = ""
        if "defaultNamingContext" in attrs:
            out = f"dn: \ndefaultNamingContext: {BASE}\n\n"
        elif "-b" in cmd and cmd[cmd.index("-b") + 1] == BASE:
            out = f"dn: {BASE}\nnTSecurityDescriptor: {self.root_sd}\n\n"
        elif expr in ("(sAMAccountName=havora-authelia)", "(sAMAccountName=havora-invite)"):
            name = expr[16:-1]
            out = self.record(name, attrs) if name in self.users else ""
        elif expr.startswith("(|(objectSid=S-1-5-32-544)"):
            out = "".join(f"dn: CN={g},CN=Users,{BASE}\ncn: {g}\n\n" for g in ("Administrators", "Domain Admins"))
        elif "sAMAccountName=havora-service-accounts" in expr:
            out = f"dn: CN=havora-service-accounts,CN=Users,{BASE}\ncn: havora-service-accounts\n\n"
        elif expr.startswith("(&(objectClass=user)(|"):
            assert f"(memberOf:1.2.840.113556.1.4.1941:=CN=Domain Admins,CN=Users,{BASE})" in expr
            assert "(primaryGroupID=512)" in expr and f"(objectSid={DOM}-502)" in expr
            for name, (groups, primary, rid, _) in self.users.items():
                if (self.groups_of(name) & {"Administrators", "Domain Admins", "havora-service-accounts"}
                        or primary == 512 or rid in (500, 502) or name in ("havora-authelia", "havora-invite")):
                    out += self.record(name, attrs)
        elif expr == "(objectClass=user)":
            out = "".join(self.record(n, attrs) for n in self.users)
        else:
            raise AssertionError(f"unerwartete Suche {cmd}")
        return subprocess.CompletedProcess(cmd, 0, out, "")


def test_first_run_allows_and_denies():
    fake = Fake()
    changes = acl.reconcile(fake)
    denied = {c[1].split(",")[0][3:] for c in fake.calls if c[0] == "set" and c[1] != BASE}
    assert denied == {"Administrator", "krbtgt", "havora-authelia", "havora-ldap-mail", "admin.test", "chef", "primär"}
    assert all(c[2] == DENY for c in fake.calls if c[1] != BASE)
    # Erlaubt wird zuletzt: Bricht der Lauf vorher ab, hat Authelia zu wenig Rechte, nie zu viele
    assert fake.calls[-1] == ("set", BASE, ALLOW)
    assert len(changes) == 8


def test_second_run_no_changes():
    fake = Fake()
    acl.reconcile(fake)
    fake.calls.clear()
    assert acl.reconcile(fake) == [] and fake.calls == []


def test_promotion_and_demotion():
    fake = Fake()
    acl.reconcile(fake)
    fake.calls.clear()
    fake.users["anna"] = (["Buchhaltung", "IT-Leitung"], 513, 1108, fake.users["anna"][3])
    assert acl.reconcile(fake) == ["anna: geschützt (Admin bzw. Dienstkonto), Zurücksetzen über Authelia verweigert"]
    assert fake.calls == [("set", dn("anna"), DENY)]
    fake.calls.clear()
    fake.users["anna"] = (["Buchhaltung"], 513, 1108, fake.users["anna"][3])
    assert acl.reconcile(fake) == ["anna: nicht mehr geschützt, Zurücksetzen über Authelia wieder erlaubt"]
    assert fake.calls == [("delete", dn("anna"), DENY)]


def test_dry_run_changes_nothing():
    fake = Fake()
    changes = acl.reconcile(fake, dry=True)
    assert changes and all(c.startswith("(Probelauf) ") for c in changes) and fake.calls == []


def test_inherited_allow_is_not_a_deny():
    assert not acl.has_ace(f"O:DAD:AI(OA;ID;CR;{acl.RESET};;{AUTHELIA})", DENY)
    assert acl.has_ace(f"O:DAD:AI{DENY.upper()}", DENY)
    # Nur die DACL zählt, nicht die SACL
    assert not acl.has_ace(f"O:DAD:AI(A;;RP;;;AU)S:AI{DENY}", DENY)


def test_failure_raises():
    def broken(cmd, **kw):
        return subprocess.CompletedProcess(cmd, 1, "", "ldb: kaputt")
    try:
        acl.reconcile(broken)
    except RuntimeError as e:
        assert "kaputt" in str(e)
    else:
        raise AssertionError("kein Fehler")


def test_invite_account_gets_same_rights():
    """havora-invite (Einladungslinks): eigenes Allow und eigene Deny-ACEs, nur solange das Konto aktiv ist."""
    fake = Fake(invite=True)
    changes = acl.reconcile(fake)
    sids = {c[2].rsplit(";", 1)[1].rstrip(")") for c in fake.calls}
    assert sids == {f"{DOM}-1105", f"{DOM}-1111"}
    invite_deny = f"(OD;;CR;{acl.RESET};;{DOM}-1111)"
    denied = {c[1].split(",")[0][3:] for c in fake.calls if c[2] == invite_deny}
    assert denied == {"Administrator", "krbtgt", "havora-authelia", "havora-invite", "havora-ldap-mail", "admin.test",
                      "chef", "primär"}
    assert ("set", BASE, f"(OA;CIIO;CR;{acl.RESET};{acl.USER_CLASS};{DOM}-1111)") in fake.calls
    assert any("über Einladungslinks verweigert" in c for c in changes)
    fake.calls.clear()
    assert acl.reconcile(fake) == []
    # deaktiviert: nur noch havora-authelia wird abgeglichen
    fake.uac["havora-invite"] = 514
    fake.users["anna"] = (["IT-Leitung"], 513, 1108, fake.users["anna"][3])
    assert [c for c in acl.reconcile(fake) if "anna" in c] == [
        "anna: geschützt (Admin bzw. Dienstkonto), Zurücksetzen über Authelia verweigert"]
