"""Einladungslinks: Token, Ablage, Gültigkeit.

Gemeinsam für havora-identity user invite (Host, root) und den Dienst
havora-identity-invite (Container im Pod havora-identity, nur
Standardbibliothek).

- Token: 32 Zufallsbytes, Base64url (43 Zeichen), steht nur im Link.
  Abgelegt wird nur der SHA-256 (Dateiname), nie das Token selbst.
- Je Einladung eine Datei invites/<sha256>.json (0600, Besitzer wie das
  Verzeichnis, also der Dienstnutzer hv-identity): Nutzer, whenCreated des
  Kontos, erstellt, gültig bis, benutzt bzw. widerrufen.
- Gültig, bis der Nutzer komplett eingerichtet ist (Entscheidung Thorsten
  2026-11-02): mark() setzt nach dem Passwort password_set_at (danach geht
  nur noch der TOTP-Schritt), consume() nach dem TOTP used_at; beides unter
  einer Sperre (flock auf .lock), nachdem der Stand erneut gelesen wurde.
- Je Nutzer gilt höchstens eine Einladung: Eine neue widerruft die offenen.
"""
import datetime
import fcntl
import hashlib
import json
import os
import re
import secrets
import stat
from contextlib import contextmanager
from pathlib import Path

TOKEN_BYTES = 32
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
# Gültigkeit: Standard 7 Tage, höchstens 30 Tage, mindestens 1 Stunde
DEFAULT_VALID = "7d"
MAX_SECONDS = 30 * 86400
MIN_SECONDS = 3600
# Benutzte, abgelaufene und widerrufene Einladungen bleiben so lange liegen
# (user status zeigt sie), danach räumt cleanup() sie weg
KEEP_DAYS = 30

OPEN, EXPIRED, USED, REVOKED = "offen", "abgelaufen", "genutzt", "widerrufen"


class InviteError(Exception):
    """Ungültige Angabe bzw. Ablage nicht nutzbar (ohne Token im Text)."""


def utcnow():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)


def iso(when):
    return when.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(text):
    return datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)


def parse_valid(text):
    """Gültigkeit "7d", "48h" bzw. "90m" in Sekunden (1 Stunde bis 30 Tage)."""
    match = re.fullmatch(r"\s*(\d+)\s*([dhm])\s*", str(text or ""))
    if not match:
        raise InviteError(f"Gültigkeit {text!r}: Zahl mit d (Tage), h (Stunden) oder m (Minuten), z. B. 7d")
    seconds = int(match.group(1)) * {"d": 86400, "h": 3600, "m": 60}[match.group(2)]
    if not MIN_SECONDS <= seconds <= MAX_SECONDS:
        raise InviteError(f"Gültigkeit {text}: zwischen 1h und 30d")
    return seconds


def new_token():
    return secrets.token_urlsafe(TOKEN_BYTES)


def valid_format(token):
    return bool(token) and TOKEN_RE.fullmatch(token) is not None


def token_hash(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def state(record, now=None):
    """offen, abgelaufen, genutzt oder widerrufen."""
    now = now or utcnow()
    if record.get("revoked_at"):
        return REVOKED
    if record.get("used_at"):
        return USED
    if parse_time(record["expires_at"]) <= now:
        return EXPIRED
    return OPEN


class _LocalDir:
    """Ersatz für havora.safefs.Dir im Container (nur Standardbibliothek).

    Dort ist root der Dienstnutzer selbst, es gibt keine Rechteausweitung;
    trotzdem relativ zum Verzeichnis-Deskriptor, ohne Symlink-Folge am
    letzten Namen und atomar mit Zufallsnamen.
    """
    _DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

    def __init__(self, fd, path):
        self.fd, self.path = fd, Path(path)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        os.close(self.fd)

    @staticmethod
    def _name(name):
        if "/" in name or name in ("", ".", ".."):
            raise OSError(f"ungültiger Name {name!r}")
        return name

    def read(self, name):
        fd = os.open(self._name(name), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=self.fd)
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                raise OSError(f"{self.path / name}: keine reguläre Datei")
            return f.read()

    def write(self, name, data, mode, uid=-1, gid=-1):
        tmp = f".{self._name(name)}.{secrets.token_hex(6)}.havora-tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=self.fd)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                if uid != -1 or gid != -1:
                    os.fchown(f.fileno(), uid, gid)
                os.fchmod(f.fileno(), mode)
                os.fsync(f.fileno())
            os.rename(tmp, name, src_dir_fd=self.fd, dst_dir_fd=self.fd)
        except BaseException:
            os.unlink(tmp, dir_fd=self.fd)
            raise

    def mkdir(self, name, mode, uid=-1, gid=-1):
        try:
            os.mkdir(self._name(name), 0o700, dir_fd=self.fd)
        except FileExistsError:
            pass
        with self.opendir(name) as d:
            if uid != -1 or gid != -1:
                os.fchown(d.fd, uid, gid)
            os.fchmod(d.fd, mode)

    def opendir(self, name):
        return _LocalDir(os.open(self._name(name), self._DIR, dir_fd=self.fd), self.path / name)

    def unlink(self, name, missing_ok=False):
        try:
            os.unlink(self._name(name), dir_fd=self.fd)
        except FileNotFoundError:
            if not missing_ok:
                raise


class _LocalFs:
    """Teilmenge von havora.safefs (opendir, SafeFsError) für den Container."""
    SafeFsError = OSError

    @staticmethod
    def opendir(path):
        return _LocalDir(os.open(str(path), _LocalDir._DIR), path)


def default_fs():
    """havora.safefs aus havora-core (>= 0.79.0), sonst (Container) der Ersatz."""
    try:
        from havora import safefs
    except ImportError:
        return _LocalFs
    return safefs


class Store:
    """Ablage unter <root>/invites; root gehört dem Dienstnutzer (im Container: root).

    root (Host: /srv/hv/identity/invite) gehört hv-identity, der dort jeden
    Eintrag durch einen Symlink ersetzen kann. Deshalb alle Zugriffe über
    havora.safefs bzw. relativ zum Verzeichnis-Deskriptor ohne Symlink-Folge:
    atomar mit Zufallsnamen, Eigentümer und Rechte per fchown/fchmod.
    """

    def __init__(self, root, fs=None):
        self.root = Path(root)
        self.dir = self.root / "invites"
        self.fs = fs or default_fs()

    @contextmanager
    def _open(self, sub=None, create=False):
        """Deskriptor von root bzw. root/<sub>; SafeFsError wird zu InviteError."""
        try:
            with self.fs.opendir(str(self.root)) as root:
                if sub is None:
                    yield root
                    return
                if create:
                    root.mkdir(sub, 0o700, *self._owner(root))
                with root.opendir(sub) as d:
                    yield d
        except self.fs.SafeFsError as e:
            if isinstance(e, OSError):
                raise
            raise InviteError(f"Ablage {self.root}: {e}") from None

    @staticmethod
    def _owner(d):
        """(uid, gid) von root zum Übernehmen, nur als root – sonst (-1, -1)."""
        st = os.fstat(d.fd)
        return (st.st_uid, st.st_gid) if os.geteuid() == 0 else (-1, -1)

    def ensure(self):
        """Verzeichnis anlegen (0700, Besitzer wie root)."""
        if not self.root.is_dir():
            raise InviteError(f"{self.root} fehlt (havora apply ausgeführt, Einladungen eingeschaltet?)")
        with self._open("invites", create=True):
            pass

    @contextmanager
    def locked(self):
        self.ensure()
        with self._open() as root:
            fd = os.open(".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=root.fd)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise InviteError(f"{self.root}/.lock: keine reguläre Datei")
                uid, gid = self._owner(root)
                if uid != -1 and (st.st_uid, st.st_gid) != (uid, gid):
                    os.fchown(fd, uid, gid)
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield
            finally:
                os.close(fd)

    def _path(self, digest):
        if not HASH_RE.fullmatch(digest):
            raise InviteError("ungültiger Schlüssel")
        return self.dir / f"{digest}.json"

    def _write(self, digest, record):
        name = self._path(digest).name
        data = (json.dumps(record, indent=1, sort_keys=True) + "\n").encode()
        with self._open() as root:
            uid, gid = self._owner(root)
        with self._open("invites") as d:
            d.write(name, data, 0o600, uid, gid)

    def load(self, digest):
        try:
            name = self._path(digest).name
            with self._open("invites") as d:
                return json.loads(d.read(name))
        except (OSError, ValueError, InviteError, self.fs.SafeFsError):
            return None

    def records(self):
        """[(sha256, Einladung)], älteste zuerst."""
        if not self.dir.is_dir():
            return []
        found = []
        with self._open("invites") as d:
            for name in os.listdir(d.fd):
                digest = name[:-5]
                if not name.endswith(".json") or not HASH_RE.fullmatch(digest):
                    continue
                try:
                    record = json.loads(d.read(name))
                except (OSError, ValueError, self.fs.SafeFsError):
                    continue
                found.append((digest, record))
        # Gleiche Sekunde (neue Einladung widerruft die alte): die widerrufene zuerst
        return sorted(found, key=lambda item: (item[1].get("created_at", ""), item[1].get("revoked_at") is None))

    def latest(self):
        """{nutzer klein: neueste Einladung}."""
        result = {}
        for _, record in self.records():
            result[record["user"].lower()] = record
        return result

    def create(self, user, when_created, seconds, force=False, created_by="root", now=None):
        """Neue Einladung; widerruft offene Einladungen desselben Nutzers. Gibt (token, Einladung) zurück."""
        now = now or utcnow()
        token = new_token()
        record = {"version": 1, "user": user, "when_created": when_created, "created_at": iso(now),
                  "expires_at": iso(now + datetime.timedelta(seconds=seconds)), "force": bool(force),
                  "created_by": created_by, "password_set_at": None, "used_at": None, "revoked_at": None}
        with self.locked():
            for digest, other in self.records():
                if other["user"].lower() == user.lower() and state(other, now) == OPEN:
                    other["revoked_at"] = iso(now)
                    self._write(digest, other)
            self._write(token_hash(token), record)
        return token, record

    def revoke(self, user, now=None):
        """Offene Einladungen des Nutzers widerrufen; Anzahl."""
        now = now or utcnow()
        count = 0
        with self.locked():
            for digest, record in self.records():
                if record["user"].lower() == user.lower() and state(record, now) == OPEN:
                    record["revoked_at"] = iso(now)
                    self._write(digest, record)
                    count += 1
        return count

    def check(self, token, now=None):
        """(sha256, Einladung) einer offenen Einladung oder (None, Grund) – Grund nur fürs Protokoll."""
        if not valid_format(token):
            return None, "format"
        digest = token_hash(token)
        record = self.load(digest)
        if record is None:
            return None, "unbekannt"
        current = state(record, now)
        if current != OPEN:
            return None, current
        return digest, record

    def mark(self, digest, field, now=None, before=None):
        """Zeitpunkt field (password_set_at bzw. used_at) setzen, wenn die Einladung noch offen ist.

        before(record) läuft unter der Sperre vor dem Markieren (z. B. das
        Passwort setzen); scheitert es, bleibt alles, wie es war. Gibt die
        Einladung zurück oder None, wenn sie nicht (mehr) offen ist.
        """
        now = now or utcnow()
        with self.locked():
            record = self.load(digest)
            if record is None or state(record, now) != OPEN:
                return None
            if before is not None:
                before(record)
            record[field] = iso(utcnow())
            self._write(digest, record)
        return record

    def consume(self, digest, now=None, before=None):
        """Einladung verbrauchen (Nutzer komplett eingerichtet: Passwort und TOTP)."""
        return self.mark(digest, "used_at", now, before)

    def cleanup(self, now=None, keep_days=KEEP_DAYS):
        """Erledigte Einladungen nach keep_days löschen; Anzahl."""
        now = now or utcnow()
        limit = now - datetime.timedelta(days=keep_days)
        count = 0
        with self.locked():
            for digest, record in self.records():
                current = state(record, now)
                if current == OPEN:
                    continue
                when = record.get("used_at") or record.get("revoked_at") or record["expires_at"]
                if parse_time(when) < limit:
                    with self._open("invites") as d:
                        d.unlink(self._path(digest).name, missing_ok=True)
                    count += 1
        return count
