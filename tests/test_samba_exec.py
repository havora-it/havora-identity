"""Tests für sbin/freehold-samba-exec.

Verändern das System (Nutzer, /run/user, /etc/default) und laufen deshalb
nur in einem Wegwerf-Container als root: tests/run-in-container.sh
"""
import json
import os
import pwd
import subprocess
from pathlib import Path

import pytest

WRAPPER = Path(__file__).resolve().parent.parent / "sbin" / "freehold-samba-exec"
DEFAULTS = Path("/etc/default/freehold-identity")

pytestmark = pytest.mark.skipif(
    os.environ.get("FREEHOLD_TEST_CONTAINER") != "1" or os.geteuid() != 0,
    reason="nur im Test-Container als root",
)

RUNUSER_STUB = """#!/bin/sh
# Attrappe: runuser -u <nutzer> -- <befehl…>
[ "$1" = -u ] || exit 97
user=$2; shift 2
[ "$1" = -- ] || exit 98
shift
FAKE_RUNUSER_USER=$user exec "$@"
"""

PODMAN_STUB = """#!/usr/bin/python3
import json, os, sys
json.dump({
    "argv": sys.argv[1:],
    "user": os.environ.get("FAKE_RUNUSER_USER"),
    "runtime": os.environ.get("XDG_RUNTIME_DIR"),
    "bus": os.environ.get("DBUS_SESSION_BUS_ADDRESS"),
    "cwd": os.getcwd(),
    "stdin": sys.stdin.read(),
}, sys.stdout)
"""


@pytest.fixture(scope="session")
def service_user():
    try:
        pwd.getpwnam("fo-identity")
    except KeyError:
        subprocess.run(["useradd", "--system", "--no-create-home", "fo-identity"], check=True)
    uid = pwd.getpwnam("fo-identity").pw_uid
    Path(f"/run/user/{uid}").mkdir(parents=True, exist_ok=True)
    return uid


@pytest.fixture()
def env(tmp_path, service_user):
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    for name, body in (("runuser", RUNUSER_STUB), ("podman", PODMAN_STUB)):
        f = stubs / name
        f.write_text(body)
        f.chmod(0o755)
    links = tmp_path / "links"
    links.mkdir()
    for tool in ("samba-tool", "testparm", "smbstatus"):
        (links / tool).symlink_to(WRAPPER)
    DEFAULTS.unlink(missing_ok=True)
    yield {"PATH": f"{stubs}:/usr/sbin:/usr/bin:/sbin:/bin", "links": links}
    DEFAULTS.unlink(missing_ok=True)


def run(cmd, env, **kw):
    return subprocess.run(
        [str(c) for c in cmd],
        env={"PATH": env["PATH"]},
        capture_output=True,
        text=True,
        **({"stdin": subprocess.DEVNULL} if "input" not in kw else {}),
        **kw,
    )


def test_symlink_ruft_werkzeug_im_container(env, service_user):
    r = run([env["links"] / "samba-tool", "user", "list"], env)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["argv"] == ["exec", "-i", "samba-dc", "samba-tool", "user", "list"]
    assert out["user"] == "fo-identity"
    assert out["runtime"] == f"/run/user/{service_user}"
    # ohne Session-Bus fiele Podman auf cgroupfs zurück, exec scheiterte (VM-Test)
    assert out["bus"] == f"unix:path=/run/user/{service_user}/bus"
    assert out["cwd"] == "/"


def test_direktaufruf(env):
    r = run([WRAPPER, "testparm", "-s"], env)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["argv"][-2:] == ["testparm", "-s"]


def test_argumente_mit_leerzeichen_bleiben_erhalten(env):
    r = run([env["links"] / "samba-tool", "user", "add", "anna muster", "--given-name=Anna M."], env)
    assert json.loads(r.stdout)["argv"][-3:] == ["add", "anna muster", "--given-name=Anna M."]


def test_stdin_wird_durchgereicht(env):
    r = run([env["links"] / "samba-tool", "user", "setpassword", "anna"], env, input="Geheim1!\n")
    assert json.loads(r.stdout)["stdin"] == "Geheim1!\n"


def test_unbekanntes_werkzeug(env):
    r = run([WRAPPER, "bash", "-c", "id"], env)
    assert r.returncode == 2
    assert "kein unterstütztes Samba-Werkzeug" in r.stderr


def test_ohne_argument(env):
    r = run([WRAPPER], env)
    assert r.returncode == 2


def test_nicht_root_wird_abgewiesen(env):
    # Direkt aufrufen: das tmp-Verzeichnis von pytest ist für nobody nicht lesbar
    r = run([WRAPPER, "smbstatus"], env, preexec_fn=lambda: os.setuid(65534))
    assert r.returncode == 1
    assert "nur als root" in r.stderr


def test_defaults_ueberschreiben_container(env):
    DEFAULTS.write_text("FREEHOLD_IDENTITY_CONTAINER=dc1\n")
    r = run([env["links"] / "smbstatus"], env)
    assert json.loads(r.stdout)["argv"][:3] == ["exec", "-i", "dc1"]


def test_fehlender_dienstnutzer(env):
    DEFAULTS.write_text("FREEHOLD_IDENTITY_USER=fo-gibtsnicht\n")
    r = run([env["links"] / "smbstatus"], env)
    assert r.returncode == 1
    assert "Dienstnutzer fo-gibtsnicht fehlt" in r.stderr
