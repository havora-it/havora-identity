"""module/bin/hooks: rotate (samba_admin) und release (module purge), samba-tool ersetzt."""
import importlib.machinery
import importlib.util
import io
import json
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def hooks(monkeypatch):
    loader = importlib.machinery.SourceFileLoader("hooks", str(ROOT / "module/bin/hooks"))
    spec = importlib.util.spec_from_loader("hooks", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    calls, existing = [], {"havora-ldap-mail", "havora-adressbuch", "havora-admin"}

    def samba(*args, data=None):
        calls.append((args, data))
        code = 0
        if args[1:3] == ("user", "show") and args[3] not in existing:
            code = 255
        return subprocess.CompletedProcess(args, code, "", "")
    monkeypatch.setattr(module, "samba", samba)
    monkeypatch.setattr(module, "running", lambda: True)
    return module, calls


def run(module, monkeypatch, hook, data, phase=None):
    monkeypatch.setenv("HAVORA_HOOK", hook)
    if phase:
        monkeypatch.setenv("HAVORA_PHASE", phase)
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(data) + "\n"))
    module.main()


MAIL = {"module": "mail", "databases": [], "valkey": None, "ldap_accounts": ["havora-ldap-mail"],
        "oidc_clients": ["bulwark"], "ad_accounts": ["havora-adressbuch"],
        "reserved_accounts": ["havora-admin", "havora-sso-issuer"], "smtp": None, "chat_bot": None}


def test_release_deletes_existing_havora_accounts(hooks, monkeypatch):
    module, calls = hooks
    run(module, monkeypatch, "release", MAIL)
    deleted = [a[3] for a, _ in calls if a[1:3] == ("user", "delete")]
    assert deleted == ["havora-ldap-mail", "havora-adressbuch", "havora-admin"]


def test_release_ignores_foreign_names(hooks, monkeypatch):
    module, calls = hooks
    run(module, monkeypatch, "release", {**MAIL, "ldap_accounts": [], "ad_accounts": ["Administrator"],
                                         "reserved_accounts": [], "smtp": "havora-smtp-vault"})
    assert [a[3] for a, _ in calls] == ["havora-smtp-vault"]


def test_release_later_when_dc_down(hooks, monkeypatch):
    module, calls = hooks
    monkeypatch.setattr(module, "running", lambda: False)
    with pytest.raises(SystemExit) as e:
        run(module, monkeypatch, "release", MAIL)
    assert e.value.code == 75 and calls == []


def test_rotate_samba_admin_via_stdin(hooks, monkeypatch):
    module, calls = hooks
    run(module, monkeypatch, "rotate", {"secret": "samba_admin", "old": "Alt1", "new": "Neu2"}, "prepare")
    run(module, monkeypatch, "rotate", {"secret": "samba_admin", "old": "Alt1", "new": "Neu2"}, "rollback")
    run(module, monkeypatch, "rotate", {"secret": "samba_admin", "old": "Alt1", "new": "Neu2"}, "commit")
    assert calls == [(("samba-tool", "user", "setpassword", "Administrator"), "Neu2\nNeu2\n"),
                     (("samba-tool", "user", "setpassword", "Administrator"), "Alt1\nAlt1\n")]
