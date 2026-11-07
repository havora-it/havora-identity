"""scripts/certsync: LDAPS-Zertifikat des DC aus dem Speicher von havora-proxy nach Samba."""
import importlib.machinery
import importlib.util
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load():
    loader = importlib.machinery.SourceFileLoader("certsync", str(ROOT / "module" / "scripts" / "certsync"))
    spec = importlib.util.spec_from_loader("certsync", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def setup(tmp_path):
    tls = tmp_path / "tls"
    tls.mkdir()
    for name, text in (("key.pem", "selbst-key"), ("cert.pem", "selbst-cert"), ("ca.pem", "selbst-ca")):
        (tls / name).write_text(text)
    (tls / "key.pem").chmod(0o600)
    caddy = tmp_path / "caddy" / "127.0.0.1-9000-acme-acme-directory" / "dc.ad.firma.internal"
    caddy.mkdir(parents=True)
    (caddy / "dc.ad.firma.internal.crt").write_text("pki-cert")
    (caddy / "dc.ad.firma.internal.key").write_text("pki-key")
    root = tmp_path / "root.pem"
    root.write_text("pki-root")
    return {"NAME": "dc.ad.firma.internal", "CADDY_CERTIFICATES": str(tmp_path / "caddy"), "TLS_DIR": str(tls),
            "ROOT": str(root), "USER": "hv-identity"}


def test_certsync(tmp_path):
    cs = load()
    conf = setup(tmp_path)
    calls = []

    def run(argv, **kw):
        calls.append(argv)
        return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()
    tls = Path(conf["TLS_DIR"])
    inode = (tls / "ca.pem").stat().st_ino
    assert cs.certsync(conf, run) == ["key.pem", "cert.pem", "ca.pem"]
    assert (tls / "cert.pem").read_text() == "pki-cert" and (tls / "key.pem").read_text() == "pki-key"
    assert (tls / "ca.pem").read_text() == "pki-root"
    assert (tls / "ca.pem").stat().st_ino == inode                 # Datei-Mounts sehen den Inhalt
    assert oct((tls / "key.pem").stat().st_mode & 0o777) == "0o600"
    assert (tls / "samba-selbstsigniert" / "cert.pem").read_text() == "selbst-cert"
    assert calls[0][1:] == ["smbcontrol", "ldap_server", "reload-certs"]
    assert calls[1][-2:] == ["havora-identity-authelia.service", "havora-identity-samadcon.service"]
    # Zweiter Lauf: nichts zu tun
    calls.clear()
    assert cs.certsync(conf, run) == [] and calls == []
    # Erneuerung: nur Zertifikat und Schlüssel, Authelia bleibt
    crt = Path(conf["CADDY_CERTIFICATES"]) / "127.0.0.1-9000-acme-acme-directory" / "dc.ad.firma.internal"
    (crt / "dc.ad.firma.internal.crt").write_text("pki-cert-2")
    os.utime(crt / "dc.ad.firma.internal.crt")
    assert cs.certsync(conf, run) == ["cert.pem"]
    assert len(calls) == 1
    assert (tls / "samba-selbstsigniert" / "cert.pem").read_text() == "selbst-cert"


def test_reload_fails_restarts_samba(tmp_path):
    cs = load()
    conf = setup(tmp_path)
    calls = []

    def run(argv, **kw):
        calls.append(argv)
        return type("R", (), {"returncode": 1 if "smbcontrol" in argv else 0, "stdout": "", "stderr": "x"})()
    cs.certsync(conf, run)
    assert calls[1][-1] == "havora-identity-samba.service"


def test_without_certificate(tmp_path, capsys):
    cs = load()
    conf = setup(tmp_path)
    for p in Path(conf["CADDY_CERTIFICATES"]).rglob("*.crt"):
        p.unlink()
    assert cs.certsync(conf, lambda *a, **k: None) == []
    assert "noch kein Zertifikat" in capsys.readouterr().out


# --- Angriffe über Symlinks (havora.safefs): certsync läuft als root
# (Timer); TLS-Verzeichnis gehört hv-identity, der Caddy-Speicher hv-proxy.
# Nur als root aussagekräftig (CI-Container).
import pytest  # noqa: E402

ATTACKER = 65534  # nobody
needs_root = pytest.mark.skipif(os.geteuid() != 0, reason="Angriffstest braucht root (Container)")


def hostile(tmp_path):
    conf = setup(tmp_path)
    for p in [tmp_path / "tls", *(tmp_path / "caddy").rglob("*"), tmp_path / "caddy"]:
        if p.is_dir():
            os.chown(p, ATTACKER, ATTACKER)
    victim = tmp_path / "victim"
    victim.write_text("GEHEIM")
    return conf, victim


def intact(v):
    st = v.stat()
    return v.read_text() == "GEHEIM" and (st.st_uid, st.st_mode & 0o777) == (0, 0o644)


def ok(*a, **k):
    return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()


@needs_root
def test_certsync_symlink_file(tmp_path):
    cs = load()
    conf, victim = hostile(tmp_path)
    (tmp_path / "tls" / "key.pem").unlink()
    (tmp_path / "tls" / "key.pem").symlink_to(victim)
    with pytest.raises(Exception, match="Symlink"):
        cs.certsync(conf, ok)
    assert intact(victim)


@needs_root
def test_certsync_symlink_dir(tmp_path):
    cs = load()
    conf, victim = hostile(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    os.chown(home, ATTACKER, ATTACKER)
    (home / "tls").symlink_to(tmp_path)
    conf["TLS_DIR"] = str(home / "tls")
    with pytest.raises(Exception, match="Symlink"):
        cs.certsync(conf, ok)
    assert intact(victim) and not (tmp_path / "key.pem").exists()


@needs_root
def test_certsync_symlink_in_caddy_storage(tmp_path):
    cs = load()
    conf, victim = hostile(tmp_path)
    key = next((tmp_path / "caddy").rglob("*.key"))
    key.unlink()
    key.symlink_to(victim)
    with pytest.raises(Exception, match="Symlink"):
        cs.certsync(conf, ok)
    assert b"GEHEIM" not in (tmp_path / "tls" / "key.pem").read_bytes()
