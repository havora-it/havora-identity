"""scripts/token-guard: OIDC-Tokens gesperrter AD-Konten in Authelia widerrufen (ADR 0034, A7/A8)."""
import importlib.machinery
import importlib.util
import sqlite3
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
loader = importlib.machinery.SourceFileLoader("token_guard", str(ROOT / "module" / "scripts" / "token-guard"))
spec = importlib.util.spec_from_loader("token_guard", loader)
guard = importlib.util.module_from_spec(spec)
loader.exec_module(guard)

LDIF = """# record 1
dn: CN=Anna,CN=Users,DC=ad
sAMAccountName: Anna
userAccountControl: 514

# record 2
dn: CN=Ben,CN=Users,DC=ad
sAMAccountName: ben
userAccountControl: 512

# record 3
dn: CN=Carl,CN=Users,DC=ad
sAMAccountName: carl
userAccountControl: 66050
"""

# Ausschnitt des Schemas von Authelia 4.39 (Spalten, die token-guard nutzt)
SCHEMA = """
CREATE TABLE user_opaque_identifier (id INTEGER PRIMARY KEY, service TEXT, sector_id TEXT, username TEXT,
    identifier CHAR(36) UNIQUE);
CREATE TABLE oauth2_refresh_token_session (id INTEGER PRIMARY KEY, client_id TEXT, subject CHAR(36),
    active BOOLEAN NOT NULL DEFAULT FALSE, revoked BOOLEAN NOT NULL DEFAULT FALSE);
CREATE TABLE oauth2_access_token_session (id INTEGER PRIMARY KEY, client_id TEXT, subject CHAR(36),
    active BOOLEAN NOT NULL DEFAULT FALSE, revoked BOOLEAN NOT NULL DEFAULT FALSE);
INSERT INTO user_opaque_identifier VALUES (1, 'openid', '', 'anna', 'sub-anna'), (2, 'openid', '', 'ben', 'sub-ben');
INSERT INTO oauth2_refresh_token_session (client_id, subject, active, revoked) VALUES
    ('cloud', 'sub-anna', 1, 0), ('cloud', 'sub-anna', 0, 0), ('mail', 'sub-anna', 1, 0), ('cloud', 'sub-ben', 1, 0);
INSERT INTO oauth2_access_token_session (client_id, subject, active, revoked) VALUES
    ('cloud', 'sub-anna', 1, 0), ('cloud', 'sub-ben', 1, 0);
"""


def ldbsearch(cmd, **kw):
    assert cmd[1:4] == ["ldbsearch", "-H", "/var/lib/samba/private/sam.ldb"]
    return subprocess.CompletedProcess(cmd, 0, LDIF, "")


def make_db(tmp_path, monkeypatch):
    db = tmp_path / "db.sqlite3"
    con = sqlite3.connect(db)
    con.executescript(SCHEMA)
    con.close()
    monkeypatch.setattr(guard, "DB", db)
    return db


def active(db, table):
    con = sqlite3.connect(db)
    rows = con.execute(f"SELECT subject, active, revoked FROM {table} ORDER BY id").fetchall()
    con.close()
    return rows


def test_disabled_accounts():
    assert guard.disabled_accounts(run=ldbsearch) == ["anna", "carl"]


def test_expired_accounts_count_as_disabled():
    """accountExpires in der Vergangenheit wie gesperrt (Audit havora-mail 0.24.1:
    expired-ad-account-keeps-device-passwords); 0 und 2^63-1: läuft nie ab."""
    ldif = "".join(f"# record\ndn: CN={n},DC=ad\nsAMAccountName: {n}\nuserAccountControl: 512\n{v}\n"
                   for n, v in (("alt", "accountExpires: 130000000000000000"),
                                ("neu", "accountExpires: 200000000000000000"),
                                ("nie", "accountExpires: 9223372036854775807"),
                                ("null", "accountExpires: 0"), ("ohne", "")))
    calls = []

    def run(cmd, **kw):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, ldif, "")
    assert guard.disabled_accounts(run=run) == ["alt"]
    assert "accountExpires" in calls[0]


def test_ad_error():
    def broken(cmd, **kw):
        return subprocess.CompletedProcess(cmd, 1, "", "kein DC")
    try:
        guard.disabled_accounts(run=broken)
    except RuntimeError as e:
        assert "kein DC" in str(e)
    else:
        raise AssertionError("kein Fehler")


def test_revoke_only_disabled(tmp_path, monkeypatch):
    db = make_db(tmp_path, monkeypatch)
    counts = guard.revoke(["anna", "carl"])
    assert counts == {"anna": {"oauth2_refresh_token_session": 2, "oauth2_access_token_session": 1}}
    assert active(db, "oauth2_refresh_token_session") == [
        ("sub-anna", 0, 1), ("sub-anna", 0, 0), ("sub-anna", 0, 1), ("sub-ben", 1, 0)]
    assert active(db, "oauth2_access_token_session") == [("sub-anna", 0, 1), ("sub-ben", 1, 0)]
    # Zweiter Lauf: nichts mehr gültig
    assert guard.revoke(["anna", "carl"]) == {}


def test_dry_run_changes_nothing(tmp_path, monkeypatch):
    db = make_db(tmp_path, monkeypatch)
    before = active(db, "oauth2_refresh_token_session")
    assert guard.revoke(["anna"], dry=True)["anna"]["oauth2_refresh_token_session"] == 2
    assert active(db, "oauth2_refresh_token_session") == before


def test_without_db_or_names(tmp_path, monkeypatch):
    monkeypatch.setattr(guard, "DB", tmp_path / "fehlt.sqlite3")
    assert guard.revoke(["anna"]) == {}
    make_db(tmp_path, monkeypatch)
    assert guard.revoke([]) == {}


def test_runs_with_mfa_guard_service():
    service = (ROOT / "debian" / "havora-identity.havora-identity-mfa-guard.service").read_text()
    assert "ExecStart=-/usr/share/havora/modules/identity/scripts/token-guard" in service
