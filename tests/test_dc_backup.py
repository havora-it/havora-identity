"""Tägliches Backup des DC (scripts/dc-backup, Entscheidung Thorsten 2026-12-05).

samba-tool läuft hier als Attrappe (HAVORA_SAMBA_EXEC), systemctl ebenso
(PATH); geprüft werden Ablauf, Überschreiben, Fehlerfälle, Statuszeile und
die Erkennung durch das Checkmk-Plugin samba-ad-dc.
"""
import os
import pwd
import re
import subprocess
import tarfile
import time
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "module/scripts/dc-backup"
META = yaml.safe_load((ROOT / "module/module.yaml").read_text())
SERVICE = ROOT / "debian/havora-identity.havora-identity-dc-backup.service"
TIMER = ROOT / "debian/havora-identity.havora-identity-dc-backup.timer"

# Attrappe für havora-samba-exec: schreibt ein Archiv wie samba-tool domain
# backup online in --targetdir (Containerpfad /var/lib/samba/backups → DIR)
SAMBA_EXEC = r"""#!/usr/bin/python3
import io, json, os, sys, tarfile, time
args = sys.argv[1:]
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(json.dumps({"argv": args, "container": os.environ.get("HAVORA_IDENTITY_CONTAINER")}) + "\n")
mode = os.environ.get("FAKE_MODE", "ok")
if mode == "fail":
    print("ERROR(runtime): kaputt", file=sys.stderr)
    sys.exit(255)
target = next(a.split("=", 1)[1] for a in args if a.startswith("--targetdir="))
target = target.replace("/var/lib/samba/backups", os.environ["FAKE_DIR"], 1)
if mode == "none":
    sys.exit(0)
members = ["backup.txt", "private/sam.ldb", "private/secrets.ldb", "sysvol.tar.gz"]
if mode == "incomplete":
    members.remove("sysvol.tar.gz")
name = os.path.join(target, "samba-backup-ad.muster.de-%s.tar.bz2" % time.strftime("%Y-%m-%dT%H-%M-%S"))
with tarfile.open(name, "w:bz2") as tar:
    for m in members:
        data = (os.environ.get("FAKE_CONTENT", "x") + m).encode()
        info = tarfile.TarInfo("./" + m)
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
"""

# Attrappe für systemctl show -p <eigenschaft> --value <unit>
SYSTEMCTL = """#!/bin/sh
for a in "$@"; do
	case $a in
	*.service) echo "${FAKE_RESULT-success}" ;;
	*.timer) echo "${FAKE_TIMER_ACTIVE-}" ;;
	esac
done
"""


@pytest.fixture()
def box(tmp_path):
    d = tmp_path / "dc-backup"
    d.mkdir()
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "samba-exec").write_text(SAMBA_EXEC)
    (bin_dir / "samba-exec").chmod(0o755)
    (bin_dir / "systemctl").write_text(SYSTEMCTL)
    (bin_dir / "systemctl").chmod(0o755)
    smb = tmp_path / "smb.conf"
    smb.write_text("[global]\n\tnetbios name = DC\n\trealm = AD.MUSTER.DE\n\tworkgroup = MUSTER\n")
    log = tmp_path / "log.jsonl"
    env = dict(os.environ, HAVORA_DC_BACKUP_DIR=str(d), HAVORA_DC_BACKUP_SMBCONF=str(smb),
               HAVORA_DC_BACKUP_OWNER=pwd.getpwuid(os.getuid()).pw_name,
               HAVORA_DC_BACKUP_LOCK=str(tmp_path / "lock"),
               HAVORA_SAMBA_EXEC=str(bin_dir / "samba-exec"), FAKE_DIR=str(d), FAKE_LOG=str(log),
               PATH=f"{bin_dir}:{os.environ['PATH']}")
    return d, env, log


def run(env, *args, **extra):
    return subprocess.run(["sh", str(SCRIPT), *args], env={**env, **extra}, capture_output=True, text=True,
                          timeout=60)


def members(path):
    with tarfile.open(path, "r:bz2") as tar:
        return {m.name: tar.extractfile(m).read().decode() for m in tar.getmembers() if m.isfile()}


def test_run_writes_one_archive_and_overwrites(box):
    d, env, log = box
    first = run(env, "run", FAKE_CONTENT="eins-")
    assert first.returncode == 0, first.stderr
    archive = d / "samba-backup.tar.bz2"
    assert sorted(p.name for p in d.iterdir()) == ["samba-backup.tar.bz2"]
    assert members(archive)["./private/sam.ldb"] == "eins-private/sam.ldb"
    assert archive.stat().st_mode & 0o777 == 0o600
    inode = archive.stat().st_ino
    second = run(env, "run", FAKE_CONTENT="zwei-")
    assert second.returncode == 0, second.stderr
    # Überschrieben per rename: neue Datei, genau eine, kein Arbeitsverzeichnis
    assert sorted(p.name for p in d.iterdir()) == ["samba-backup.tar.bz2"]
    assert archive.stat().st_ino != inode
    assert members(archive)["./private/sam.ldb"] == "zwei-private/sam.ldb"
    calls = [yaml.safe_load(line) for line in log.read_text().splitlines()]
    assert calls[0]["container"] == "havora-identity-samba"
    assert calls[0]["argv"] == ["samba-tool", "domain", "backup", "online", "--server=dc.ad.muster.de",
                                "--targetdir=/var/lib/samba/backups/.partial/run",
                                "--authentication-file=/etc/samba/havora-backup.auth"]


@pytest.mark.parametrize("mode, message", [("fail", "kaputt"), ("none", "kein Archiv"),
                                           ("incomplete", "fehlt sysvol.tar.gz")])
def test_failed_run_keeps_previous_archive(box, mode, message):
    d, env, _ = box
    assert run(env, "run", FAKE_CONTENT="alt-").returncode == 0
    result = run(env, "run", FAKE_MODE=mode, FAKE_CONTENT="neu-")
    assert result.returncode != 0
    assert message in result.stderr
    assert sorted(p.name for p in d.iterdir()) == ["samba-backup.tar.bz2"]
    assert members(d / "samba-backup.tar.bz2")["./backup.txt"] == "alt-backup.txt"


def test_stale_partial_removed(box):
    d, env, _ = box
    (d / ".partial/run").mkdir(parents=True)
    (d / ".partial/run/samba-backup-alt.tar.bz2").write_text("halb")
    assert run(env, "run").returncode == 0
    assert sorted(p.name for p in d.iterdir()) == ["samba-backup.tar.bz2"]


def test_run_without_realm_or_dir(box, tmp_path):
    d, env, _ = box
    empty = tmp_path / "leer.conf"
    empty.write_text("[global]\n")
    assert "kein realm" in run(env, "run", HAVORA_DC_BACKUP_SMBCONF=str(empty)).stderr
    assert "fehlt" in run(env, "run", HAVORA_DC_BACKUP_DIR=str(tmp_path / "nicht-da")).stderr


def test_parallel_run_refused(box):
    d, env, _ = box
    import fcntl
    with open(env["HAVORA_DC_BACKUP_LOCK"], "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        result = run(env, "run")
    assert result.returncode != 0 and "läuft schon" in result.stderr


def status(env, **extra):
    result = run(env, "status", **extra)
    assert result.returncode == 0, result.stderr
    line = result.stdout.strip()
    assert "\n" not in line
    return line


@pytest.mark.parametrize("hours, state", [(0, 0), (25, 0), (27, 1), (49, 1), (51, 2)])
def test_status_age(box, hours, state):
    d, env, _ = box
    archive = d / "samba-backup.tar.bz2"
    archive.write_bytes(b"x" * 4096)
    t = time.time() - hours * 3600 - 60
    os.utime(archive, (t, t))
    line = status(env)
    assert line.startswith(f'{state} "Identity_DC_Backup" backup_age=')
    assert ";93600;180000 backup_size=4096 " in line


def test_status_failed_last_run_warns(box):
    d, env, _ = box
    (d / "samba-backup.tar.bz2").write_bytes(b"x")
    line = status(env, FAKE_RESULT="exit-code")
    assert line.startswith('1 "Identity_DC_Backup"') and "letzter Lauf fehlgeschlagen (exit-code" in line


def test_status_without_archive(box):
    d, env, _ = box
    now = int(time.time())
    assert status(env, FAKE_TIMER_ACTIVE=f"@{now - 600}").startswith('0 "Identity_DC_Backup" - noch kein Archiv')
    assert status(env, FAKE_TIMER_ACTIVE=f"@{now - 600}", FAKE_RESULT="exit-code").startswith("1 ")
    assert status(env, FAKE_TIMER_ACTIVE=f"@{now - 30 * 3600}").startswith("1 ")
    assert status(env, FAKE_TIMER_ACTIVE=f"@{now - 60 * 3600}").startswith("2 ")
    assert "nicht aktiv" in status(env, FAKE_TIMER_ACTIVE="")


def test_module_declarations():
    ds = next(d for d in META["datasets"] if d["name"] == "identity/dc-backup")
    assert ds["properties"] == {"recordsize": "1M", "com.sun:auto-snapshot:frequent": "false"}
    assert {"run": "scripts/dc-backup-status"} in META["status_checks"]
    assert "havora-identity-dc-backup.timer" in META["enable"]
    assert "havora-backup" in META["ad_accounts"]
    assert {"name": "backup_admin", "type": "password", "rotate": "restart"} in META["secrets"]
    entry = next(e for e in META["files"] if e["template"] == "havora-backup.auth.j2")
    assert entry["mode"] == "0600" and entry["dest"] == "{{ home }}/etc/havora-backup.auth"
    quadlet = (ROOT / "module/quadlet/havora-identity-samba.container").read_text()
    assert "Volume=%h/dc-backup:/var/lib/samba/backups\n" in quadlet
    assert re.search(r"^ExecStartPre=mkdir -p .*%h/dc-backup", quadlet, re.MULTILINE)
    assert "--name=havora-identity-dc-backup --no-enable" in (ROOT / "debian/rules").read_text()
    timer = TIMER.read_text()
    assert "OnCalendar=*-*-* 01:30:00" in timer and "OnActiveSec=15min" in timer
    assert (ROOT / "module/scripts/dc-backup-status").stat().st_mode & 0o111


def test_checkmk_plugin_finds_job():
    """Wie timer_jobs in samba-ad-dc/container-apps (cmk-push-agent): Befehl
    des Dienstes plus Inhalt des Skripts ohne Kommentare, auf 2000 Zeichen
    gekürzt; gesucht wird der Aufruf von samba-tool domain backup und der Name
    des Containers (CMK_HOST_JOBS: nur Jobs, die den Container nennen)."""
    exec_start = re.search(r"^ExecStart=(.*)$", SERVICE.read_text(), re.MULTILINE).group(1)
    path = exec_start.split()[0]
    assert path == "/usr/share/havora/modules/identity/scripts/dc-backup"
    assert SCRIPT.stat().st_size <= 65536
    body = " ".join(line for line in SCRIPT.read_text().splitlines()
                    if not re.match(r"^\s*(#|$)", line))
    job = f"{exec_start} [{path}: {body}]"[:2000]
    assert re.search(r"samba-tool[^#]*domain\s+backup", job)
    assert re.search(r"(?<![\w])havora-identity-samba(?![\w])", job)


def test_archive_name_matches_plugin_patterns():
    # BACKUP_PATTERNS des Plugins: *.tar.bz2 u. a.; Arbeitsverzeichnis tiefer
    # als find -maxdepth 2
    text = SCRIPT.read_text()
    assert "archive=samba-backup.tar.bz2" in text
    assert "/var/lib/samba/backups/.partial/run" in text
