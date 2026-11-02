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


class Store:
    """Ablage unter <root>/invites; root gehört dem Dienstnutzer (im Container: root)."""

    def __init__(self, root):
        self.root = Path(root)
        self.dir = self.root / "invites"

    def ensure(self):
        """Verzeichnis anlegen (0700, Besitzer wie root)."""
        if not self.root.is_dir():
            raise InviteError(f"{self.root} fehlt (havora apply ausgeführt, Einladungen eingeschaltet?)")
        self.dir.mkdir(mode=0o700, exist_ok=True)
        self._own(self.dir)

    def _own(self, path):
        st = self.root.stat()
        if os.geteuid() == 0 and (path.stat().st_uid, path.stat().st_gid) != (st.st_uid, st.st_gid):
            os.chown(path, st.st_uid, st.st_gid)

    @contextmanager
    def locked(self):
        self.ensure()
        lock = self.root / ".lock"
        fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            self._own(lock)
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def _path(self, digest):
        if not HASH_RE.fullmatch(digest):
            raise InviteError("ungültiger Schlüssel")
        return self.dir / f"{digest}.json"

    def _write(self, digest, record):
        path = self._path(digest)
        tmp = path.with_name(f".{digest}.neu")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(json.dumps(record, indent=1, sort_keys=True) + "\n")
        self._own(tmp)
        os.replace(tmp, path)

    def load(self, digest):
        try:
            return json.loads(self._path(digest).read_text())
        except (OSError, ValueError, InviteError):
            return None

    def records(self):
        """[(sha256, Einladung)], älteste zuerst."""
        if not self.dir.is_dir():
            return []
        found = []
        for path in self.dir.glob("*.json"):
            try:
                record = json.loads(path.read_text())
            except (OSError, ValueError):
                continue
            found.append((path.stem, record))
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
                    self._path(digest).unlink(missing_ok=True)
                    count += 1
        return count
