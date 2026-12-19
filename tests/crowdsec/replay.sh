#!/bin/sh
# Anmeldesperre (Parser havora/identity-login-logs, Szenario
# havora/identity-login-bf) mit einer echten CrowdSec-Engine prüfen (Replay
# im Container, braucht podman und Netz für Image und Hub). Läuft nicht in
# der CI (kein podman im CI-Container), sondern auf einem Testhost:
#   [PODMAN_OPTS=…] [CROWDSEC_SRC=<klon freehold-crowdsec>] sh tests/crowdsec/replay.sh [ergebnisdatei]
# Spielt Zeilen von Authelia 4.39 im Format von journalctl -o short (Kennung
# authelia) ab. Vorlage der 1FA-Zeile: Journal der Demo (18.12.2026, IP
# ersetzt). Mit CROWDSEC_SRC kommt profiles.yaml aus havora-crowdsec
# (Sperrdauer 10m für havora/*-login-bf, sonst 4h), geprüft an den
# Decisions. Außerdem: cscli entfernt die Collection LePresidente/authelia
# ohne Rückfrage (wie havora-crowdsec sync, hub.txt remove).
set -eu
IMAGE=${CROWDSEC_IMAGE:-docker.io/crowdsecurity/crowdsec:v1.8.2-slim}
NAME=havora-identity-cs-replay-$$
src=$(cd "$(dirname "$0")/../.." && pwd)
out=${1:-}
work=$(mktemp -d)
cleanup() {
	podman rm -f "$NAME" >/dev/null 2>&1 || true
	rm -rf "${work:?}"
}
trap cleanup EXIT INT TERM

mkdir -p "$work/parsers" "$work/scenarios" "$work/logs"
cp "$src/module/templates/crowdsec-login-parser.yaml.j2" "$work/parsers/havora-identity-login.yaml"
cp "$src/module/templates/crowdsec-login-scenario.yaml.j2" "$work/scenarios/havora-identity-login-bf.yaml"
if [ -n "${CROWDSEC_SRC:-}" ]; then
	sed -e 's/{{ config.crowdsec.login_ban_duration }}/10m/' -e 's/{{ config.crowdsec.ban_duration }}/4h/' \
		"$CROWDSEC_SRC/module/templates/profiles.yaml.j2" >"$work/profiles.yaml"
fi

log="$work/logs/authelia.log"
: >"$log"
# line <mm:ss> <ip> <faktor> <nutzer> <pfad>
line() {
	printf 'Dec 19 10:%s demo authelia[2001]: time="2026-12-19T10:%s+01:00" level=error msg="Unsuccessful %s authentication attempt by user '"'"'%s'"'"'" error="authentication failed. Cause: error occurred performing bind: LDAP Result Code 49 \\"Invalid Credentials\\": 80090308: LdapErr: DSID-0C0903A9, comment: AcceptSecurityContext error, data 52e, v1db1" method=POST path=%s remote_ip=%s\n' \
		"$1" "$1" "$3" "$4" "$5" "$2" >>"$log"
}
# A: 6 falsche Passwörter in einer Minute: Sperre
for s in 00 10 20 30 40 50; do line "00:$s" 203.0.113.10 1FA anna /api/firstfactor; done
# B: 5 falsche Passwörter: keine Sperre
for s in 00 10 20 30 40; do line "01:$s" 203.0.113.11 1FA anna /api/firstfactor; done
# C: 6 falsche TOTP-Codes in 90 s: Sperre
for s in 00 15 30 45; do line "02:$s" 203.0.113.12 TOTP anna /api/secondfactor/totp; done
for s in 00 30; do line "03:$s" 203.0.113.12 TOTP anna /api/secondfactor/totp; done
# D: 8 Fehlversuche, einer alle 3 Minuten (Tippfehler über den Tag): keine Sperre
for m in 10 13 16 19 22 25 28 31; do line "$m:00" 203.0.113.13 1FA bernd /api/firstfactor; done
# E: 6 fehlgeschlagene WebAuthn-Anmeldungen: Sperre
for s in 00 05 10 15 20 25; do line "04:$s" 203.0.113.14 WebAuthn anna /api/secondfactor/webauthn; done
# F: privates Netz (Büro, VPN): nie (crowdsecurity/whitelists)
for s in 00 05 10 15 20 25 30; do line "05:$s" 192.168.1.20 1FA anna /api/firstfactor; done
# G: Nutzername täuscht eine Adresse vor: Sperre nur für die echte
for s in 00 05 10 15 20 25; do line "06:$s" 203.0.113.15 1FA "x remote_ip=198.51.100.66" /api/firstfactor; done
# H: 6 verschiedene (auch unbekannte) Nutzernamen: Sperre
n=0
for u in anna bernd chef admin test info; do n=$((n + 1)); line "07:0$n" 203.0.113.16 1FA "$u" /api/firstfactor; done
# I: wiederverwendeter TOTP-Code (Demo-Zeile) und Ratenlimit: keine Sperre
for s in 00 01 02 03 04 05 06; do
	printf 'Dec 19 10:08:%s demo authelia[2001]: time="2026-12-19T10:08:%s+01:00" level=error msg="Error occurred validating a TOTP authentication for user '"'"'anna'"'"': error occurred satisfying security policies" error="the user has already used this code recently and will not be permitted to reuse it" method=POST path=/api/secondfactor/totp remote_ip=203.0.113.17\n' "$s" "$s" >>"$log"
	printf 'Dec 19 10:08:%s demo authelia[2001]: time="2026-12-19T10:08:%s+01:00" level=warning msg="Rate Limit Exceeded" bucket=2 delay=22.5 method=POST path=/api/secondfactor/totp remote_ip=203.0.113.17\n' "$s" "$s" >>"$log"
done

# Profile liest die LAPI (Hauptprozess des Containers) beim Start; der
# Replay-Lauf (-no-api) schickt seine Alarme dorthin
profiles=""
[ ! -f "$work/profiles.yaml" ] || profiles="-v $work/profiles.yaml:/etc/crowdsec/profiles.yaml:ro"
# shellcheck disable=SC2086 # PODMAN_OPTS, profiles: mehrere Optionen
podman run -d --name "$NAME" ${PODMAN_OPTS:-} -e DISABLE_ONLINE_API=true -e CROWDSEC_BYPASS_DB_VOLUME_CHECK=true -e COLLECTIONS="crowdsecurity/linux" \
	-v "$work:/havora:ro" $profiles "$IMAGE" >/dev/null
ready=0
for _ in $(seq 1 90); do
	if ! podman container exists "$NAME" || [ "$(podman inspect -f '{{.State.Running}}' "$NAME")" != true ]; then
		break
	fi
	if podman exec "$NAME" cscli lapi status >/dev/null 2>&1; then ready=1; break; fi
	sleep 2
done
[ "$ready" = 1 ] || { echo "FEHLER: CrowdSec im Container nicht bereit"; podman logs --tail 20 "$NAME"; exit 1; }
# Wie ein Server mit havora-identity <= 0.60.0, dann sync mit hub.txt remove
podman exec "$NAME" cscli collections install LePresidente/authelia >/dev/null
removed=OK
podman exec "$NAME" cscli collections remove LePresidente/authelia </dev/null >"$work/remove.txt" 2>&1 || removed=FEHLER
if podman exec "$NAME" cscli scenarios list -o raw | grep -q 'LePresidente/authelia'; then removed=FEHLER; fi
podman exec "$NAME" sh -c 'cp /havora/parsers/*.yaml /etc/crowdsec/parsers/s01-parse/ &&
	cp /havora/scenarios/*.yaml /etc/crowdsec/scenarios/'
podman exec "$NAME" crowdsec -t -error
podman exec "$NAME" sh -c 'head -n1 /havora/logs/authelia.log >/tmp/one.log &&
	cscli explain --file /tmp/one.log --type syslog -v' >"$work/explain.txt" 2>&1 || true
podman exec "$NAME" crowdsec -dsn file:///havora/logs/authelia.log -type syslog -no-api >/dev/null 2>&1
podman exec "$NAME" cscli alerts list -l 0 -o json >"$work/alerts.json"

result=$(python3 - "$work/alerts.json" "$work/explain.txt" "$removed" "$([ -f "$work/profiles.yaml" ] && echo profil)" <<'EOF'
import json, re, sys
from datetime import datetime, timezone
alerts = json.load(open(sys.argv[1])) or []
got, durations = {}, {}
for a in alerts:
    ip = (a.get("source") or {}).get("ip") or (a.get("source") or {}).get("value")
    got.setdefault(ip, set()).add(a.get("scenario"))
    for d in a.get("decisions") or []:
        # duration ist die Restzeit ab jetzt (Go-Format, z. B. -4h11m3.2s);
        # Sperrdauer = Restzeit + (jetzt - Ende des Alarms, Logzeit)
        try:
            text = d["duration"]
            sign = -1 if text.startswith("-") else 1
            secs = sum(float(v) * {"h": 3600, "m": 60, "s": 1, "ms": 0.001}[u]
                       for v, u in re.findall(r"([0-9.]+)(h|ms|m|s)", text))
            stop = datetime.fromisoformat(a["stop_at"].replace("Z", "+00:00"))
            total = sign * secs + (datetime.now(timezone.utc) - stop).total_seconds()
            durations.setdefault(ip, set()).add(round(total / 60))
        except (KeyError, ValueError, AttributeError):
            durations.setdefault(ip, set()).add(f"? {sorted(d)} {sorted(a)}")
bf = {"havora/identity-login-bf"}
want = {"203.0.113.10": bf, "203.0.113.11": set(), "203.0.113.12": bf, "203.0.113.13": set(),
        "203.0.113.14": bf, "192.168.1.20": set(), "203.0.113.15": bf, "198.51.100.66": set(),
        "203.0.113.16": bf, "203.0.113.17": set()}
fail = 0
for ip, scen in want.items():
    have = got.get(ip, set())
    ok = have == scen
    print(("OK" if ok else "FEHLER") + f" {ip}: erwartet {sorted(scen) or 'keine Sperre'}, bekommen {sorted(have) or 'keine'}")
    fail |= not ok
if sys.argv[4]:
    for ip in [i for i, s in want.items() if s]:
        ds = durations.get(ip, set())
        ok = ds == {10}
        print(("OK" if ok else "FEHLER") + f" Sperrdauer {ip}: {sorted(ds, key=str) or 'keine Decision'} min (erwartet 10, Profil havora_login_remediation)")
        fail |= not ok
explain = open(sys.argv[2]).read()
ok = "havora/identity-login-logs" in explain and "havora/identity-login-bf" in explain
print(("OK" if ok else "FEHLER") + " cscli explain: echte 1FA-Zeile über havora/identity-login-logs zum Szenario")
fail |= not ok
print(sys.argv[3] + " cscli collections remove LePresidente/authelia ohne Rückfrage")
fail |= sys.argv[3] != "OK"
print("Ergebnis: " + ("FEHLER" if fail else "OK"))
EOF
)
echo "$result"
[ -z "$out" ] || { echo "$result"; echo "--- explain"; cat "$work/explain.txt"; echo "--- remove"; cat "$work/remove.txt"; } >"$out"
echo "$result" | grep -q '^Ergebnis: OK'
