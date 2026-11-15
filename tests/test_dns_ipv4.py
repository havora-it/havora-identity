"""scripts/dns-ipv4: AAAA-Einträge des DC entfernen, alles andere bleibt (Issue #67)."""
import importlib.machinery
import importlib.util
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
loader = importlib.machinery.SourceFileLoader("dns_ipv4", str(ROOT / "module" / "scripts" / "dns-ipv4"))
spec = importlib.util.spec_from_loader("dns_ipv4", loader)
dns = importlib.util.module_from_spec(spec)
loader.exec_module(dns)

A, NS, SOA, SRV, AAAA = 1, 2, 6, 33, 28


def rec(kind, data):
    return SimpleNamespace(wType=kind, data=data)


class FakeSamDB:
    """dns_lookup/dns_replace wie SamDB, Zonen im Speicher."""

    def __init__(self, zone):
        self.zone = zone
        self.replaced = []

    def dns_lookup(self, name):
        if name not in self.zone:
            raise RuntimeError(9714, "WERR_DNS_ERROR_NAME_DOES_NOT_EXIST")
        # Wie Samba 4.25: (Dn, Einträge)
        return (f"DC={name}", list(self.zone[name]))

    def dns_replace(self, name, records):
        self.replaced.append(name)
        self.zone[name] = list(records)


def zone():
    v6 = "2001:db8:e2e::1"
    return {
        "dc.ad.muster.de": [rec(A, "10.91.0.210"), rec(AAAA, v6)],
        "ad.muster.de": [rec(SOA, "dc"), rec(NS, "dc.ad.muster.de"), rec(A, "10.91.0.210"), rec(AAAA, v6)],
        "gc._msdcs.ad.muster.de": [rec(A, "10.91.0.210"), rec(AAAA, v6)],
        "DomainDnsZones.ad.muster.de": [rec(A, "10.91.0.210")],
        # Mitglied mit eigener IPv6-Adresse: nicht Sache des DC
        "pc1.ad.muster.de": [rec(A, "10.77.0.9"), rec(AAAA, "2001:db8::9")],
        "_ldap._tcp.ad.muster.de": [rec(SRV, "dc.ad.muster.de")],
    }


def names():
    return dns.dc_names("dc", "ad.muster.de", "ad.muster.de")


def test_dc_names():
    assert names() == ["dc.ad.muster.de", "ad.muster.de", "gc._msdcs.ad.muster.de",
                       "DomainDnsZones.ad.muster.de", "ForestDnsZones.ad.muster.de"]


def test_removes_only_aaaa_of_dc():
    db = FakeSamDB(zone())
    removed = dns.clean(db, names())
    assert removed == [("dc.ad.muster.de", 1), ("ad.muster.de", 1), ("gc._msdcs.ad.muster.de", 1)]
    # Nur geänderte Namen geschrieben, fehlender Name (ForestDnsZones) übersprungen
    assert db.replaced == ["dc.ad.muster.de", "ad.muster.de", "gc._msdcs.ad.muster.de"]
    assert [r.wType for r in db.zone["dc.ad.muster.de"]] == [A]
    assert [r.wType for r in db.zone["ad.muster.de"]] == [SOA, NS, A]
    # Andere Rechner und SRV unverändert
    assert [r.wType for r in db.zone["pc1.ad.muster.de"]] == [A, AAAA]
    assert [r.wType for r in db.zone["_ldap._tcp.ad.muster.de"]] == [SRV]


def test_idempotent():
    db = FakeSamDB(zone())
    dns.clean(db, names())
    db.replaced.clear()
    assert dns.clean(db, names()) == []
    assert db.replaced == []


def test_dry_run_changes_nothing():
    db = FakeSamDB(zone())
    removed = dns.clean(db, names(), dry_run=True)
    assert [n for n, _ in removed] == ["dc.ad.muster.de", "ad.muster.de", "gc._msdcs.ad.muster.de"]
    assert db.replaced == []
    assert AAAA in [r.wType for r in db.zone["dc.ad.muster.de"]]


def test_other_errors_logged_not_fatal():
    """Fehlender Name still, andere Fehler gemeldet; die übrigen Namen laufen weiter."""
    class Broken(FakeSamDB):
        def dns_lookup(self, name):
            if name == "gc._msdcs.ad.muster.de":
                raise RuntimeError(5, "WERR_ACCESS_DENIED")
            return super().dns_lookup(name)

    db = Broken(zone())
    log = []
    removed = dns.clean(db, names(), log=log.append)
    assert log == ["FEHLER gc._msdcs.ad.muster.de: (5, 'WERR_ACCESS_DENIED')"]
    assert [n for n, _ in removed] == ["dc.ad.muster.de", "ad.muster.de"]


def test_record_list_without_dn():
    """Ältere Samba-Versionen liefern nur die Liste der Einträge."""
    class Old(FakeSamDB):
        def dns_lookup(self, name):
            return super().dns_lookup(name)[1]

    db = Old(zone())
    assert [n for n, _ in dns.clean(db, names())] == ["dc.ad.muster.de", "ad.muster.de", "gc._msdcs.ad.muster.de"]
