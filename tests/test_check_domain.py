"""Prüfung scripts/check-domain: Domain, Realm und NetBIOS-Name nach der Einrichtung unveränderlich."""
import json
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "module" / "scripts" / "check-domain"
MESSAGE = "Die Domain kann nach der Einrichtung nicht geändert werden, der Server muss neu aufgesetzt werden."
# Partitionen wie nach samba-tool domain provision (Samba 4.24, Realm ad.muster.de)
PARTITIONS = ["DC=AD,DC=MUSTER,DC=DE.ldb", "CN=CONFIGURATION,DC=AD,DC=MUSTER,DC=DE.ldb",
              "CN=SCHEMA,CN=CONFIGURATION,DC=AD,DC=MUSTER,DC=DE.ldb",
              "DC=DOMAINDNSZONES,DC=AD,DC=MUSTER,DC=DE.ldb", "DC=FORESTDNSZONES,DC=AD,DC=MUSTER,DC=DE.ldb",
              "metadata.tdb"]


def config(primary="muster.de", realm="ad.muster.de", netbios="MUSTER"):
    return {"domain": {"primary": primary}, "identity": {"realm": realm, "netbios_domain": netbios}}


def run(home, cfg):
    return subprocess.run([str(SCRIPT)], input=json.dumps(cfg), capture_output=True, text=True,
                          env={"HAVORA_HOME": str(home), "PATH": "/usr/bin:/bin"})


@pytest.fixture
def home(tmp_path):
    """Home von hv-identity nach der Provisionierung."""
    private = tmp_path / "lib" / "private"
    (private / "sam.ldb.d").mkdir(parents=True)
    (private / "sam.ldb").write_bytes(b"TDB file")
    for name in PARTITIONS:
        (private / "sam.ldb.d" / name).write_bytes(b"")
    (tmp_path / "lib" / "provision-smb.conf").write_text(
        "# Global parameters\n[global]\n\tnetbios name = DC\n\trealm = AD.MUSTER.DE\n"
        "\tserver role = active directory domain controller\n\tworkgroup = MUSTER\n")
    (tmp_path / "lib" / "havora-domain").write_text("REALM=AD.MUSTER.DE\nDOMAIN=MUSTER\nPRIMARY_DOMAIN=muster.de\n")
    return tmp_path


def test_not_provisioned(tmp_path):
    """Vor der Einrichtung (keine sam.ldb) ist alles erlaubt."""
    assert run(tmp_path, config(primary="neu.de", realm="ad.neu.de")).returncode == 0


def test_unchanged(home):
    result = run(home, config())
    assert result.returncode == 0, result.stdout
    # Groß-/Kleinschreibung zählt nicht
    assert run(home, config(primary="Muster.DE", realm="AD.muster.de", netbios="muster")).returncode == 0


def test_realm_changed(home):
    """Neue Domain mit abgeleitetem Realm ad.<domain>: abgewiesen, Realm aus sam.ldb."""
    result = run(home, config(primary="neu.de", realm="ad.neu.de"))
    assert result.returncode == 1
    assert result.stdout.startswith(MESSAGE)
    assert "Realm eingerichtet AD.MUSTER.DE (sam.ldb), Antwortdatei AD.NEU.DE (identity.realm)" in result.stdout
    assert "Domain eingerichtet muster.de, Antwortdatei neu.de (domain.primary)" in result.stdout


def test_realm_only(home):
    result = run(home, config(realm="dc.muster.de"))
    assert result.returncode == 1
    assert "Antwortdatei DC.MUSTER.DE (identity.realm)" in result.stdout
    assert "domain.primary" not in result.stdout


def test_primary_only(home):
    """Realm ausdrücklich behalten, Domain geändert: ebenfalls abgewiesen."""
    result = run(home, config(primary="neu.de"))
    assert result.returncode == 1
    assert "(domain.primary)" in result.stdout and "identity.realm" not in result.stdout


def test_netbios_changed(home):
    result = run(home, config(netbios="ANDERS"))
    assert result.returncode == 1
    assert "NetBIOS-Name eingerichtet MUSTER, Antwortdatei ANDERS" in result.stdout


def test_sam_ldb_wins_over_conf(home):
    """Maßgeblich ist die Datenbank, nicht eine (z. B. von Hand geänderte) Konfiguration."""
    (home / "lib" / "provision-smb.conf").write_text("[global]\n\trealm = AD.NEU.DE\n\tworkgroup = MUSTER\n")
    (home / "lib" / "havora-domain").unlink()
    result = run(home, config(primary="neu.de", realm="ad.neu.de"))
    assert result.returncode == 1
    assert "Realm eingerichtet AD.MUSTER.DE (sam.ldb)" in result.stdout


def test_older_install_without_marker(home):
    """Ältere Einrichtung ohne havora-domain: Realm aus sam.ldb, NetBIOS aus provision-smb.conf."""
    (home / "lib" / "havora-domain").unlink()
    assert run(home, config()).returncode == 0
    assert run(home, config(netbios="ANDERS")).returncode == 1
    # Domain ohne Marker unbekannt; der abgeleitete Realm fällt trotzdem auf
    assert run(home, config(primary="neu.de", realm="ad.neu.de")).returncode == 1


def test_fallback_provision_conf(home):
    for f in (home / "lib" / "private" / "sam.ldb.d").iterdir():
        f.unlink()
    result = run(home, config(realm="ad.neu.de"))
    assert result.returncode == 1
    assert "Realm eingerichtet AD.MUSTER.DE (provision-smb.conf)" in result.stdout
