"""scripts/certsync: LDAPS-Zertifikat des DC aus dem Speicher von havora-proxy nach Samba.

Echte Ketten mit openssl: eigene CA (certificates: pki, Anker ROOT) und eine
nachgebaute Let's-Encrypt-Kette (Wurzel in einem Zertifikatsspeicher mit
Hash-Links wie /etc/ssl/certs, CA_PATH)."""
import importlib.machinery
import importlib.util
import os
import subprocess
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
LE_DIR = "acme-v02.api.letsencrypt.org-directory"
PKI_DIR = "127.0.0.1-9000-acme-acme-directory"


def load():
    loader = importlib.machinery.SourceFileLoader("certsync", str(ROOT / "module" / "scripts" / "certsync"))
    spec = importlib.util.spec_from_loader("certsync", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def ssl(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


def key(d, name):
    ssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", f"{name}.key", cwd=d)


def ca(d, name, subject, issuer=None):
    """Wurzel (issuer None) bzw. Zwischen-CA; Dateien <name>.key und <name>.crt in d."""
    key(d, name)
    ext = d / f"{name}.ext"
    ext.write_text("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
                   "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
    if issuer is None:
        ssl("req", "-new", "-x509", "-key", f"{name}.key", "-subj", subject, "-days", "3650",
            "-extensions", "v3", "-config", str(conf(d)), "-out", f"{name}.crt", cwd=d)
    else:
        ssl("req", "-new", "-key", f"{name}.key", "-subj", subject, "-out", f"{name}.csr", cwd=d)
        ssl("x509", "-req", "-in", f"{name}.csr", "-CA", f"{issuer}.crt", "-CAkey", f"{issuer}.key",
            "-CAcreateserial", "-days", "3650", "-extfile", str(ext), "-out", f"{name}.crt", cwd=d)


def conf(d):
    path = d / "openssl.cnf"
    path.write_text("[req]\ndistinguished_name=dn\n[dn]\n[v3]\nbasicConstraints=critical,CA:TRUE\n"
                    "keyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n")
    return path


def leaf(d, name, dns, issuer, key_name=None):
    """Serverzertifikat für dns (Kette: Blatt + issuer.crt wie im Speicher von Caddy) -> (crt, key) als Bytes."""
    key_name = key_name or name
    if not (d / f"{key_name}.key").exists():
        key(d, key_name)
    ext = d / f"{name}.ext"
    ext.write_text(f"basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                   f"extendedKeyUsage=serverAuth\nsubjectAltName=DNS:{dns}\n")
    ssl("req", "-new", "-key", f"{key_name}.key", "-subj", "/CN=" + dns, "-out", f"{name}.csr", cwd=d)
    ssl("x509", "-req", "-in", f"{name}.csr", "-CA", f"{issuer}.crt", "-CAkey", f"{issuer}.key",
        "-CAcreateserial", "-days", "90", "-extfile", str(ext), "-out", f"{name}.crt", cwd=d)
    chain = (d / f"{name}.crt").read_bytes() + (d / f"{issuer}.crt").read_bytes()
    return chain, (d / f"{key_name}.key").read_bytes()


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    """Zwei Hierarchien: eigene CA (havora-pki) und nachgebautes Let's Encrypt."""
    d = tmp_path_factory.mktemp("pki")
    ca(d, "pki-root", "/CN=Havora Muster Root CA")
    ca(d, "pki-int", "/CN=Havora Muster Intermediate CA", "pki-root")
    ca(d, "le-root", "/O=Internet Security Research Group/CN=ISRG Root X1")
    ca(d, "le-int", "/O=Let's Encrypt/CN=R12", "le-root")
    ca(d, "other-root", "/CN=Fremde Root")
    # Zertifikatsspeicher des Systems: Hash-Links (update-ca-certificates)
    store = d / "store"
    store.mkdir()
    for name in ("other-root", "le-root"):
        digest = subprocess.run(["openssl", "x509", "-noout", "-subject_hash", "-in", str(d / f"{name}.crt")],
                                check=True, capture_output=True, text=True).stdout.strip()
        (store / f"{digest}.0").write_bytes((d / f"{name}.crt").read_bytes())
    certs = {
        "pki": leaf(d, "pki-dc", "dc.ad.muster.de", "pki-int", "dc-key"),
        "pki2": leaf(d, "pki-dc2", "dc.ad.muster.de", "pki-int", "dc-key"),
        "wildcard": leaf(d, "le-wild", "*.ad.muster.de", "le-int", "dc-key"),
        "wildcard2": leaf(d, "le-wild2", "*.ad.muster.de", "le-int", "dc-key"),
        "dc": leaf(d, "le-dc", "dc.ad.muster.de", "le-int", "dc-key"),
        "fremd": leaf(d, "le-fremd", "dc.ad.anders.de", "le-int", "dc-key"),
        "falscher-key": leaf(d, "le-fk", "dc.ad.muster.de", "le-int", "anderer-key"),
    }
    # Zertifikat mit anderem Schlüssel als dem im Speicher abgelegten
    certs["falscher-key"] = (certs["falscher-key"][0], certs["dc"][1])
    return {"dir": d, "store": store, "certs": certs,
            "pki_root": (d / "pki-root.crt").read_bytes(), "le_root": (d / "le-root.crt").read_bytes()}


def store_cert(tmp_path, issuer_dir, name, pair, age=0):
    """Zertifikat im Speicher von Caddy ablegen; age: Sekunden in der Vergangenheit (mtime)."""
    d = tmp_path / "caddy" / issuer_dir / name
    d.mkdir(parents=True, exist_ok=True)
    crt, key = d / f"{name}.crt", d / f"{name}.key"
    crt.write_bytes(pair[0])
    key.write_bytes(pair[1])
    stamp = time.time() - age
    for p in (crt, key):
        os.utime(p, (stamp, stamp))
    return crt


def tls_dir(tmp_path):
    tls = tmp_path / "tls"
    tls.mkdir()
    for name, text in (("key.pem", "selbst-key"), ("cert.pem", "selbst-cert"), ("ca.pem", "selbst-ca")):
        (tls / name).write_text(text)
    (tls / "key.pem").chmod(0o600)
    return tls


def setup(tmp_path, pki):
    """certificates: pki (wie certsync.conf.j2): dc.<realm> von step-ca, Anker ROOT."""
    tls = tls_dir(tmp_path)
    store_cert(tmp_path, PKI_DIR, "dc.ad.muster.de", pki["certs"]["pki"], age=100)
    root = tmp_path / "root.pem"
    root.write_bytes(pki["pki_root"])
    return {"CERTIFICATES": "pki", "CERT_STAGE": "3", "HOST": "dc.ad.muster.de", "NAMES": "dc.ad.muster.de",
            "CADDY_CERTIFICATES": str(tmp_path / "caddy"), "TLS_DIR": str(tls), "ROOT": str(root),
            "USER": "hv-identity"}


def setup_le(tmp_path, pki):
    """certificates: letsencrypt: Wildcard bzw. dc.<realm>, Anker aus dem Zertifikatsspeicher."""
    tls = tls_dir(tmp_path)
    (tmp_path / "caddy").mkdir()
    return {"CERTIFICATES": "letsencrypt", "CERT_STAGE": "1", "HOST": "dc.ad.muster.de",
            "NAMES": "wildcard_.ad.muster.de dc.ad.muster.de", "CADDY_CERTIFICATES": str(tmp_path / "caddy"),
            "TLS_DIR": str(tls), "CA_PATH": str(pki["store"]), "USER": "hv-identity"}


class Runner:
    def __init__(self, fail=()):
        self.calls, self.fail = [], fail

    def __call__(self, argv, **kw):
        self.calls.append(argv)
        code = 1 if any(f in argv for f in self.fail) else 0
        return type("R", (), {"returncode": code, "stdout": "", "stderr": "x"})()


def test_certsync(tmp_path, pki):
    cs = load()
    conf = setup(tmp_path, pki)
    run = Runner()
    tls = Path(conf["TLS_DIR"])
    inode = (tls / "ca.pem").stat().st_ino
    assert cs.certsync(conf, run) == ["key.pem", "cert.pem", "ca.pem"]
    assert (tls / "cert.pem").read_bytes() == pki["certs"]["pki"][0]          # mit Kette
    assert (tls / "key.pem").read_bytes() == pki["certs"]["pki"][1]
    assert (tls / "ca.pem").read_bytes() == pki["pki_root"]
    assert (tls / "ca.pem").stat().st_ino == inode                 # Datei-Mounts sehen den Inhalt
    assert oct((tls / "key.pem").stat().st_mode & 0o777) == "0o600"
    assert (tls / "samba-selbstsigniert" / "cert.pem").read_text() == "selbst-cert"
    # Neuer Anker: erst Samba neu (reload-certs wirkt verzögert), dann Authelia und SAMADCON
    assert run.calls[0][-2:] == ["try-restart", "havora-identity-samba.service"]
    assert run.calls[1][-2:] == ["havora-identity-authelia.service", "havora-identity-samadcon.service"]
    # Zweiter Lauf: nichts zu tun
    run.calls.clear()
    assert cs.certsync(conf, run) == [] and run.calls == []
    # Erneuerung: nur das Zertifikat (gleicher Schlüssel), Authelia bleibt
    store_cert(tmp_path, PKI_DIR, "dc.ad.muster.de", pki["certs"]["pki2"])
    assert cs.certsync(conf, run) == ["cert.pem"]
    assert run.calls == [["/usr/sbin/havora-samba-exec", "smbcontrol", "ldap_server", "reload-certs"]]
    assert (tls / "samba-selbstsigniert" / "cert.pem").read_text() == "selbst-cert"


def test_alte_konfiguration_mit_name(tmp_path, pki):
    """certsync.conf vor 0.49.0 (NAME, ohne HOST) bis zum nächsten apply."""
    cs = load()
    conf = setup(tmp_path, pki)
    del conf["NAMES"], conf["HOST"], conf["CERTIFICATES"], conf["CERT_STAGE"]
    conf["NAME"] = "dc.ad.muster.de"
    assert cs.certsync(conf, Runner()) == ["key.pem", "cert.pem", "ca.pem"]


def test_reload_fails_restarts_samba(tmp_path, pki):
    cs = load()
    conf = setup(tmp_path, pki)
    cs.certsync(conf, Runner())
    store_cert(tmp_path, PKI_DIR, "dc.ad.muster.de", pki["certs"]["pki2"])
    run = Runner(fail=("smbcontrol",))
    assert cs.certsync(conf, run) == ["cert.pem"]
    assert run.calls[1][-1] == "havora-identity-samba.service" and len(run.calls) == 2


def test_without_certificate(tmp_path, pki, capsys):
    cs = load()
    conf = setup(tmp_path, pki)
    for p in Path(conf["CADDY_CERTIFICATES"]).rglob("*.crt"):
        p.unlink()
    assert cs.certsync(conf, Runner()) == []
    assert "noch kein Zertifikat" in capsys.readouterr().out
    assert (Path(conf["TLS_DIR"]) / "cert.pem").read_text() == "selbst-cert"


def test_letsencrypt_stufe1_wildcard(tmp_path, pki):
    """Stufe 1: Wildcard *.<realm> (wildcard_.<realm>), ca.pem = Wurzel aus dem Systemspeicher."""
    cs = load()
    conf = setup_le(tmp_path, pki)
    store_cert(tmp_path, LE_DIR, "wildcard_.ad.muster.de", pki["certs"]["wildcard"])
    run = Runner()
    tls = Path(conf["TLS_DIR"])
    assert cs.certsync(conf, run) == ["key.pem", "cert.pem", "ca.pem"]
    assert (tls / "cert.pem").read_bytes() == pki["certs"]["wildcard"][0]
    assert (tls / "ca.pem").read_bytes() == pki["le_root"]
    assert run.calls[0][-1] == "havora-identity-samba.service"
    assert run.calls[1][-2:] == ["havora-identity-authelia.service", "havora-identity-samadcon.service"]
    # ca.pem prüft die Kette wirklich (wie Authelia/SAMADCON mit der Datei als Anker)
    done = subprocess.run(["openssl", "verify", "-CAfile", str(tls / "ca.pem"), "-untrusted",
                           str(tls / "cert.pem"), "-verify_hostname", "dc.ad.muster.de", str(tls / "cert.pem")],
                          capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


def test_letsencrypt_stufenwechsel(tmp_path, pki):
    """1 -> 2: dc.<realm> ist neuer und gewinnt; gleiche Wurzel, also kein Neustart von Authelia.
    2 -> 1: das neue Wildcard gewinnt wieder."""
    cs = load()
    conf = setup_le(tmp_path, pki)
    store_cert(tmp_path, LE_DIR, "wildcard_.ad.muster.de", pki["certs"]["wildcard"], age=200)
    assert cs.certsync(conf, Runner()) == ["key.pem", "cert.pem", "ca.pem"]
    conf["CERT_STAGE"] = "2"
    store_cert(tmp_path, LE_DIR, "dc.ad.muster.de", pki["certs"]["dc"], age=100)
    run = Runner()
    assert cs.certsync(conf, run) == ["cert.pem"]
    assert (Path(conf["TLS_DIR"]) / "cert.pem").read_bytes() == pki["certs"]["dc"][0]
    assert len(run.calls) == 1
    conf["CERT_STAGE"] = "1"
    store_cert(tmp_path, LE_DIR, "wildcard_.ad.muster.de", pki["certs"]["wildcard2"])
    assert cs.certsync(conf, Runner()) == ["cert.pem"]
    assert (Path(conf["TLS_DIR"]) / "cert.pem").read_bytes() == pki["certs"]["wildcard2"][0]


def test_wechsel_pki_nach_letsencrypt(tmp_path, pki, capsys):
    """Das Zertifikat der eigenen CA (neuer im Speicher) passt nicht zur Wurzel des Systems: Bis
    Let's Encrypt ausgestellt hat, bleibt Samba beim bisherigen; danach Let's Encrypt samt ca.pem."""
    cs = load()
    conf = setup(tmp_path, pki)
    assert cs.certsync(conf, Runner()) == ["key.pem", "cert.pem", "ca.pem"]
    le = dict(conf)
    le.pop("ROOT")
    le.update(CERTIFICATES="letsencrypt", CERT_STAGE="2", CA_PATH=str(pki["store"]),
              NAMES="wildcard_.ad.muster.de dc.ad.muster.de")
    run = Runner()
    assert cs.certsync(le, run) == [] and run.calls == []
    assert "kein gültiges Zertifikat" in capsys.readouterr().out
    assert (Path(conf["TLS_DIR"]) / "ca.pem").read_bytes() == pki["pki_root"]
    store_cert(tmp_path, LE_DIR, "dc.ad.muster.de", pki["certs"]["dc"], age=500)   # älter als das von pki
    assert cs.certsync(le, run) == ["cert.pem", "ca.pem"]                          # gleicher Schlüssel
    assert (Path(conf["TLS_DIR"]) / "ca.pem").read_bytes() == pki["le_root"]
    assert run.calls[-1][-2:] == ["havora-identity-authelia.service", "havora-identity-samadcon.service"]
    # und zurück: certificates pki nimmt das Let's-Encrypt-Zertifikat nie
    store_cert(tmp_path, LE_DIR, "dc.ad.muster.de", pki["certs"]["dc"])
    assert cs.certsync(conf, Runner()) == ["cert.pem", "ca.pem"]
    assert (Path(conf["TLS_DIR"]) / "ca.pem").read_bytes() == pki["pki_root"]
    assert (Path(conf["TLS_DIR"]) / "cert.pem").read_bytes() == pki["certs"]["pki"][0]


def test_letsencrypt_ungeeignete_zertifikate(tmp_path, pki, capsys):
    """Falscher Name bzw. Schlüssel passt nicht: übersprungen, das ältere passende gewinnt."""
    cs = load()
    conf = setup_le(tmp_path, pki)
    store_cert(tmp_path, LE_DIR, "wildcard_.ad.muster.de", pki["certs"]["wildcard"], age=300)
    store_cert(tmp_path, LE_DIR, "dc.ad.muster.de", pki["certs"]["falscher-key"], age=10)
    assert cs.certsync(conf, Runner()) == ["key.pem", "cert.pem", "ca.pem"]
    assert (Path(conf["TLS_DIR"]) / "cert.pem").read_bytes() == pki["certs"]["wildcard"][0]
    (tmp_path / "b").mkdir()
    conf2 = setup_le(tmp_path / "b", pki)
    store_cert(tmp_path / "b", LE_DIR, "dc.ad.muster.de", pki["certs"]["fremd"])
    assert cs.certsync(conf2, Runner()) == []
    assert "kein gültiges Zertifikat für dc.ad.muster.de" in capsys.readouterr().out


def test_letsencrypt_ohne_wurzel_im_speicher(tmp_path, pki):
    """Wurzel nicht im Zertifikatsspeicher (z. B. letsencrypt-staging): nichts übernehmen."""
    cs = load()
    conf = setup_le(tmp_path, pki)
    empty = tmp_path / "leer"
    empty.mkdir()
    conf["CA_PATH"] = str(empty)
    store_cert(tmp_path, LE_DIR, "wildcard_.ad.muster.de", pki["certs"]["wildcard"])
    assert cs.certsync(conf, Runner()) == []
    assert (Path(conf["TLS_DIR"]) / "cert.pem").read_text() == "selbst-cert"


def test_status(tmp_path, pki):
    """havora status: selbst signiert WARN, Wechsel ausstehend WARN, passend OK."""
    cs = load()
    conf = setup(tmp_path, pki)
    assert cs.status(conf).startswith('1 "Identity_LDAPS_Zertifikat" - LDAPS noch mit dem selbst signierten')
    cs.certsync(conf, Runner())
    line = cs.status(conf)
    assert line.startswith('0 "Identity_LDAPS_Zertifikat" - LDAPS-Zertifikat von havora-pki für dc.ad.muster.de')
    # Wechsel auf Let's Encrypt beschlossen, noch nicht ausgestellt
    le = dict(conf, CERTIFICATES="letsencrypt", CERT_STAGE="1", CA_PATH=str(pki["store"]),
              NAMES="wildcard_.ad.muster.de dc.ad.muster.de")
    le.pop("ROOT")
    assert "Wechsel auf Let's Encrypt (Stufe 1) steht aus" in cs.status(le)
    assert cs.status(le).startswith("1 ")
    store_cert(tmp_path, LE_DIR, "wildcard_.ad.muster.de", pki["certs"]["wildcard"])
    cs.certsync(le, Runner())
    assert cs.status(le).startswith('0 "Identity_LDAPS_Zertifikat" - LDAPS-Zertifikat von Let\'s Encrypt (Stufe 1)')
    # ca.pem passt nicht (von Hand geändert)
    (Path(conf["TLS_DIR"]) / "ca.pem").write_bytes(pki["pki_root"])
    assert cs.status(le).startswith("2 ")


# --- Angriffe über Symlinks (havora.safefs): certsync läuft als root
# (Timer); TLS-Verzeichnis gehört hv-identity, der Caddy-Speicher hv-proxy.
# Nur als root aussagekräftig (CI-Container).

ATTACKER = 65534  # nobody
needs_root = pytest.mark.skipif(os.geteuid() != 0, reason="Angriffstest braucht root (Container)")


def hostile(tmp_path, pki):
    conf = setup(tmp_path, pki)
    for p in [tmp_path / "tls", *(tmp_path / "caddy").rglob("*"), tmp_path / "caddy"]:
        if p.is_dir():
            os.chown(p, ATTACKER, ATTACKER)
    victim = tmp_path / "victim"
    victim.write_text("GEHEIM")
    return conf, victim


def intact(v):
    st = v.stat()
    return v.read_text() == "GEHEIM" and (st.st_uid, st.st_mode & 0o777) == (0, 0o644)


@needs_root
def test_certsync_symlink_file(tmp_path, pki):
    cs = load()
    conf, victim = hostile(tmp_path, pki)
    (tmp_path / "tls" / "key.pem").unlink()
    (tmp_path / "tls" / "key.pem").symlink_to(victim)
    with pytest.raises(Exception, match="Symlink"):
        cs.certsync(conf, Runner())
    assert intact(victim)


@needs_root
def test_certsync_symlink_dir(tmp_path, pki):
    cs = load()
    conf, victim = hostile(tmp_path, pki)
    home = tmp_path / "home"
    home.mkdir()
    os.chown(home, ATTACKER, ATTACKER)
    (home / "tls").symlink_to(tmp_path)
    conf["TLS_DIR"] = str(home / "tls")
    with pytest.raises(Exception, match="Symlink"):
        cs.certsync(conf, Runner())
    assert intact(victim) and not (tmp_path / "key.pem").exists()


@needs_root
def test_certsync_symlink_in_caddy_storage(tmp_path, pki):
    cs = load()
    conf, victim = hostile(tmp_path, pki)
    key_file = next((tmp_path / "caddy").rglob("*.key"))
    key_file.unlink()
    key_file.symlink_to(victim)
    with pytest.raises(Exception, match="Symlink"):
        cs.certsync(conf, Runner())
    assert b"GEHEIM" not in (tmp_path / "tls" / "key.pem").read_bytes()


# --- Upgrade-Lauf 2026-11-25: certsync lief 3 s vor dem Reload von
# havora-proxy, das Zertifikat kam erst mit dem Timer (15 min WARN)

class States(Runner):
    """systemctl is-active liefert states[unit] (Liste: nacheinander, letzter Wert bleibt)."""
    def __init__(self, states):
        super().__init__()
        self.states = states

    def __call__(self, argv, **kw):
        self.calls.append(argv)
        out = ""
        if "is-active" in argv:
            seq = self.states.get(argv[-1], [""])
            out = seq.pop(0) if len(seq) > 1 else seq[0]
        return type("R", (), {"returncode": 0, "stdout": out + "\n", "stderr": ""})()


def test_proxy_busy(tmp_path, monkeypatch):
    cs = load()
    conf_dir = tmp_path / "proxy.d"
    (conf_dir / "sub").mkdir(parents=True)
    site = conf_dir / "sub" / "identity-dc.caddy"
    site.write_text("x")
    old = time.time() - 1000
    for p in (site, conf_dir / "sub", conf_dir):
        os.utime(p, (old, old))
    monkeypatch.setattr(cs, "PROXY_CONF", (str(conf_dir), str(tmp_path / "fehlt")))
    assert not cs.proxy_busy(States({}))
    assert cs.proxy_busy(States({"havora-proxy-caddy.service": ["reloading"]}))
    assert cs.proxy_busy(States({"havora-proxy-reload.service": ["activating"]}))
    os.utime(site)                                                  # frisch geschrieben
    assert cs.proxy_busy(States({}))
    assert not cs.proxy_busy(States({}), now=time.time() + cs.PROXY_WAIT + 1)


def test_follow_up_when_proxy_busy(tmp_path, pki, monkeypatch, capsys):
    cs = load()
    conf = setup_le(tmp_path, pki)
    monkeypatch.setattr(cs, "proxy_busy", lambda run=None: True)
    run = Runner()
    assert cs.certsync(conf, run) == []
    assert run.calls[-1][:2] == ["systemd-run", "--no-block"]
    assert run.calls[-1][-1] == "wait" and f"--unit={cs.WAIT_UNIT}" in run.calls[-1]
    assert "wartet bis zu 330 s" in capsys.readouterr().out
    # Nachläufer startet keinen weiteren; ohne laufendes Holen auch der Dienst nicht
    run.calls.clear()
    assert cs.certsync(conf, run, follow=False) == [] and run.calls == []
    monkeypatch.setattr(cs, "proxy_busy", lambda run=None: False)
    assert cs.certsync(conf, run) == [] and run.calls == []


def test_wait_takes_certificate(tmp_path, pki, monkeypatch):
    cs = load()
    conf = setup_le(tmp_path, pki)
    monkeypatch.setattr(cs, "proxy_busy", lambda run=None: True)
    sleeps = []

    def sleep(s):
        sleeps.append(s)
        if len(sleeps) == 2:                                       # havora-proxy hat es geholt
            store_cert(tmp_path, LE_DIR, "wildcard_.ad.muster.de", pki["certs"]["wildcard"])

    run = Runner()
    assert cs.wait(conf, run, sleep) == ["key.pem", "cert.pem", "ca.pem"]
    assert sleeps == [cs.PROXY_PAUSE] * 2
    assert not any(c[0] == "systemd-run" for c in run.calls)


def test_wait_bounded(tmp_path, pki, monkeypatch):
    cs = load()
    conf = setup_le(tmp_path, pki)
    monkeypatch.setattr(cs, "proxy_busy", lambda run=None: True)
    sleeps, run = [], Runner()
    assert cs.wait(conf, run, sleeps.append) == []
    assert len(sleeps) == cs.PROXY_WAIT // cs.PROXY_PAUSE
    assert run.calls == []                                         # kein weiterer Nachläufer
    # havora-proxy fertig, ohne Zertifikat: sofort weiter wie bisher
    sleeps.clear()
    monkeypatch.setattr(cs, "proxy_busy", lambda run=None: False)
    assert cs.wait(conf, run, sleeps.append) == [] and sleeps == []


def test_status_waiting(tmp_path, pki):
    cs = load()
    conf = setup(tmp_path, pki)
    line = cs.status(conf, States({cs.WAIT_UNIT: ["active"]}))
    assert line.startswith('0 "Identity_LDAPS_Zertifikat" - LDAPS wartet auf das Zertifikat von havora-proxy')
    assert cs.status(conf, States({cs.WAIT_UNIT: ["inactive"]})).startswith("1 ")
