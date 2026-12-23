"""TOTP-Erstausstattung in Authelia (havora-identity user totp, user sheet, user status).

Entscheidung Thorsten 2026-11-01: havora erzeugt den TOTP-Schlüssel eines
neuen Nutzers selbst in Authelia; er kommt mit dem Erstpasswort aufs
Einrichtungsblatt. Sonst käme der Nutzer nicht ins Webmail: Den Code zur
Einrichtung des zweiten Faktors schickt Authelia an sein eigenes Postfach.

- Erzeugen mit authelia storage user totp generate im Container
  (Algorithmus, Stellen, Periode und Aussteller aus der Konfiguration).
  Einen vorhandenen zweiten Faktor (TOTP oder WebAuthn) überschreibt havora
  nur auf ausdrücklichen Wunsch (--force bzw. --regenerate).
- Den Schlüssel liest havora nur für das Einrichtungsblatt aus Authelia
  (authelia storage user totp export uri, nur im Speicher), und nur solange
  havora ihn erzeugt hat und sich niemand damit angemeldet hat
  (last_used_at). Danach gehört er dem Nutzer.
- Der Schlüssel steht nie im Journal und nie in einer Datei von havora.
  Der Stand (/var/lib/havora-identity/totp.json) merkt sich je Konto nur
  den Zeitpunkt, zu dem havora den Schlüssel erzeugt hat (created_at in
  Authelia), und whenCreated des AD-Kontos.
- Wer welchen Faktor hat und ob er genutzt wurde, liest havora nur lesend
  aus der SQLite-Datenbank von Authelia (Tabellen totp_configurations und
  webauthn_credentials, ohne die Schlüssel).
"""
import json
import os
import re
import sqlite3
import subprocess
import urllib.parse
from pathlib import Path

HOME = Path(os.environ.get("HAVORA_IDENTITY_HOME", "/srv/hv/identity"))
STATE = Path(os.environ.get("HAVORA_TOTP_STATE", "/var/lib/havora-identity/totp.json"))
CONTAINER = "havora-identity-authelia"
CONFIG = "/config/configuration.yml"
DB = "authelia/db.sqlite3"

# Spalte TOTP in user status
NONE, OWN, PRE_UNUSED, PRE_USED, UNKNOWN = "-", "eigenes", "vorab-ungenutzt", "vorab-genutzt", "?"


class TotpError(Exception):
    """Authelia nicht erreichbar bzw. Befehl gescheitert (ohne Schlüssel im Text)."""


def authelia(*args, run=subprocess.run):
    """Befehl von Authelia im Container (als Dienstnutzer hv-identity); Ausgabe nur im Speicher.

    --collect: Scheitert der Befehl (Authelia startet beim ersten apply noch bzw. neu, Ticket
    identity#102), bleibt im Dienste-Manager von hv-identity keine Unit auf failed liegen."""
    try:
        out = run(["systemd-run", "--quiet", "--collect", "--machine=hv-identity@", "--user", "--pipe", "--wait",
                   "podman", "exec", CONTAINER, "authelia", *args, "--config", CONFIG],
                  capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise TotpError(f"Authelia nicht erreichbar: {e}") from e
    return out.returncode, out.stdout, out.stderr


def _safe(text):
    """Fehlertext ohne otpauth-URI bzw. Schlüssel (für Meldungen und Journal)."""
    text = re.sub(r"otpauth://\S+", "otpauth://…", text)
    return re.sub(r"secret=[A-Z2-7]+", "secret=…", text).strip()[-300:]


def generate(name, force=False, run=subprocess.run):
    """Neuen TOTP-Schlüssel in Authelia; gibt die otpauth-URI zurück (nur im Speicher)."""
    rc, out, err = authelia("storage", "user", "totp", "generate", name, *(["--force"] if force else []), run=run)
    found = re.search(r"with URI '(otpauth://[^']+)'", out)
    if rc != 0 or not found:
        raise TotpError(f"TOTP für {name} nicht erzeugt: {_safe(err or out) or f'Exit {rc}'}")
    return found.group(1)


def export_uri(name, run=subprocess.run):
    """otpauth-URI des TOTP von name aus Authelia, None wenn keiner da ist."""
    rc, out, err = authelia("storage", "user", "totp", "export", "uri", run=run)
    if rc != 0:
        raise TotpError(f"TOTP nicht lesbar: {_safe(err or out) or f'Exit {rc}'}")
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("otpauth://") and parse_uri(line)["account"].lower() == name.lower():
            return line
    return None


def parse_uri(uri):
    """otpauth-URI → {secret, issuer, account, algorithm, digits, period}."""
    parsed = urllib.parse.urlsplit(uri)
    if parsed.scheme != "otpauth" or parsed.netloc != "totp":
        raise ValueError("keine TOTP-URI")
    label = urllib.parse.unquote(parsed.path.lstrip("/"))
    query = dict(urllib.parse.parse_qsl(parsed.query))
    issuer, _, account = label.rpartition(":")
    return {"secret": query["secret"].upper().rstrip("="), "issuer": query.get("issuer", issuer),
            "account": account, "algorithm": query.get("algorithm", "SHA1").upper(),
            "digits": int(query.get("digits", 6)), "period": int(query.get("period", 30))}


def app_issuer(name, locale=None):
    """Aussteller für die App aus dem Kundennamen, ohne Zeichen, an denen Apps scheitern.

    Manche Apps (und pyotp bis 2.9) dekodieren die ganze URI vor dem
    Zerlegen; dann trennen "&", "+", "=", "#", "?" und "%" im Aussteller
    die Parameter bzw. ":" das Label. "&" wird zu "und" bzw. "and", der
    Rest zu Leerzeichen.
    """
    word = "und" if (locale or "de_DE")[:2] == "de" else "and"
    name = re.sub(r"\s*&\s*", f" {word} ", name)
    name = re.sub(r"[+=#?%:]", " ", name)
    return re.sub(r"\s+", " ", name).strip() or "Havora Workspace"


def sheet_uri(totp, issuer, account):
    """otpauth-URI für den QR-Code des Einrichtungsblatts: Aussteller ist der Kunde.

    Die App zeigt "<issuer>: <account>". Prüfen kann Authelia unabhängig vom
    Aussteller; es zählen Schlüssel, Algorithmus, Stellen und Periode.
    """
    label = urllib.parse.quote(f"{issuer}:{account}", safe=":@")
    query = urllib.parse.urlencode({"secret": totp["secret"], "issuer": issuer, "algorithm": totp["algorithm"],
                                    "digits": totp["digits"], "period": totp["period"]},
                                   quote_via=urllib.parse.quote)
    return f"otpauth://totp/{label}?{query}"


def factors(db=None):
    """{name klein: {"totp": {created_at, last_used_at} oder None, "webauthn": Anzahl}} aus Authelia (nur lesend)."""
    path = Path(db) if db else HOME / DB
    if not path.exists():
        raise TotpError(f"{path} fehlt (Authelia noch nicht gestartet?)")
    try:
        con = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10)
        try:
            result = {}
            for user, created, used in con.execute(
                    "SELECT username, created_at, last_used_at FROM totp_configurations"):
                result.setdefault(user.lower(), {"totp": None, "webauthn": 0})["totp"] = {
                    "created_at": str(created), "last_used_at": None if used is None else str(used)}
            for user, count in con.execute("SELECT username, COUNT(*) FROM webauthn_credentials GROUP BY username"):
                result.setdefault(user.lower(), {"totp": None, "webauthn": 0})["webauthn"] = count
            return result
        finally:
            con.close()
    except sqlite3.Error as e:
        raise TotpError(f"Datenbank von Authelia nicht lesbar: {e}") from e


def load_state():
    try:
        data = json.loads(STATE.read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(state):
    STATE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = STATE.with_suffix(".neu")
    tmp.write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")
    tmp.chmod(0o600)
    tmp.replace(STATE)


def remember(name, created_at, when_created):
    """Merken: Diesen TOTP hat havora erzeugt (ohne Schlüssel)."""
    state = load_state()
    state[name.lower()] = {"created_at": created_at, "when_created": when_created}
    save_state(state)


def skip(name, when_created, reason):
    """Merken: Für dieses Konto erzeugt die Erstausstattung keinen TOTP (mehr)."""
    state = load_state()
    state[name.lower()] = {"skipped": reason, "when_created": when_created}
    save_state(state)


def preprovisioned(name, info, when_created, state=None):
    """Ist der TOTP in Authelia der von havora erzeugte (gleiches Konto, gleicher Zeitpunkt)?"""
    entry = (load_state() if state is None else state).get(name.lower()) or {}
    totp = (info or {}).get("totp")
    return bool(totp and entry.get("created_at") == totp["created_at"]
                and entry.get("when_created") == when_created)


def label(name, info, when_created, state=None):
    """Wert der Spalte TOTP in user status."""
    totp = (info or {}).get("totp")
    if not totp:
        return NONE
    if not preprovisioned(name, info, when_created, state):
        return OWN
    return PRE_UNUSED if totp["last_used_at"] is None else PRE_USED
