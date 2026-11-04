#!/bin/sh
# Befehle für die Gegenseite werden bewusst lokal zusammengesetzt
# shellcheck disable=SC2029,SC2086
# E2E Einladungslink (havora-identity invite, Willkommensseite) in der
# Minimal-Ausstattung plus havora-mail und havora-antivirus (aus
# havora-testing), Aufbau aus lib.sh. Prüfungen mit invite-checks.py:
# Einladung per CLI, Einlösen von außen (Passwort, TOTP), Anmeldung an
# Authelia und Webmail per SSO, abgelaufene, widerrufene und geratene
# Links (CrowdSec), Rate-Limit von havora-proxy, PDF, Journal ohne
# Geheimnisse, Neustart. Danach VM löschen (--keep: behalten).
#
# Aufruf: invite-run.sh <eingabe> [--keep]
# <eingabe>: aus tests/vm/eingabe.sh (mit freehold-mail im Arbeitsbereich)
# VMID, IP, MAC, PORT: Test-VM und Port des Antwortdatei-Servers
#   PHASE=setup: nur VM und Einrichtung (VM bleibt)
set -u
input=$(cd "$1" && pwd)
keep=${2:-}
vmid=${VMID:-9289}
ip=${IP:-10.91.0.189}
mac=${MAC:-52:54:00:91:01:89}
out=/tmp/e2e-invite-$vmid
# shellcheck source=tests/vm/lib.sh
. "$input/lib.sh"
all="identity/samba identity/authelia identity/samadcon identity/invite identity/invite-helper proxy/caddy mail/stalwart mail/bulwark mail/sso"
ic() { sut "python3 /root/e2e/invite-checks.py $*"; }
ix() { sut "ip netns exec extern env E2E_SOURCE=${SRC:-192.0.2.7} python3 /root/e2e/invite-checks.py $*"; }
# Abgewiesene Links von einer eigenen Adresse: Fehlversuche zählt CrowdSec
# (havora/identity-invite-bf); 192.0.2.7 bliebe sonst für die folgenden
# Einlösungen gesperrt
neg() { sut "ip netns exec extern env E2E_SOURCE=192.0.2.12 python3 /root/e2e/invite-checks.py $*"; }
extra_ips() { sut "for a in 192.0.2.12 192.0.2.13; do ip -n extern -4 addr | grep -q \"\$a/\" || ip -n extern addr add \$a/24 dev hv-e2e-ns; done"; }
loc() { sut "MAIL_ADDR=127.0.0.1 python3 /root/mail-e2e.py $*"; }

[ -f "$input/mail-e2e.py" ] || { echo "mail-e2e.py fehlt in <eingabe> (freehold-mail im Arbeitsbereich)"; exit 1; }
setup "havora-mail havora-antivirus" havora-invite.yaml

echo "== Installation"
check "havora validate" sut "havora validate"
check "havora apply" sut_long "havora apply >/tmp/apply.txt 2>&1 || { grep -v -e '^  ' -e WARNUNG /tmp/apply.txt | tail -40; exit 1; }"
check "Idempotenz: apply -n leer" idempotent
check "Zertifikat von Pebble (Wurzel für die Prüfungen über Caddy)" mc cert
check "Wurzel der Test-CA im Host, certsync (havora-mail)" sut "cp /root/e2e-acme-root.pem /usr/local/share/ca-certificates/e2e-acme.crt && update-ca-certificates >/dev/null && havora-mail certsync && systemctl --user -M hv-mail@ restart havora-mail-bulwark.service"
check "Samba, Authelia, SAMADCON, Willkommensseite, Caddy, Stalwart, Bulwark, SSO-Brücke healthy" healthy_wait "$all"
mc smtp >/dev/null 2>&1
if [ "${PHASE:-}" = setup ]; then
	echo "== Einrichtung fertig ($failed Fehler), VM $vmid bleibt"
	exit "$failed"
fi

echo "== Willkommensseite"
check "Zweite Quelladresse im Namespace extern (192.0.2.12)" extra_ips
check "Dienst, Port, Konfiguration, Route" ic service
check "Timer-Dienst: TOTP vorab für die Nutzer der Antwortdatei" sut "systemctl start havora-identity-mfa-guard.service && havora-identity user status"
check "ina.neu: vorab erzeugten TOTP vom Blatt merken" ic old-totp ina.neu
echo "== Einladung ina.neu"
check "ina.neu: Einladung (Terminal-Ausgabe)" ic create ina.neu
check "ina.neu: Einladung neu (7d), alte widerrufen" ic create ina.neu --valid 7d
check "ina.neu: Willkommensseite aus extern (Passwort, TOTP mit pyotp)" ix redeem ina.neu
check "ina.neu: user status danach" ic after ina.neu
check "ina.neu: Anmeldung an Authelia (eigenes Passwort, neuer TOTP)" ic login ina.neu
check "ina.neu: Erstpasswort und vorab erzeugter TOTP gelten nicht mehr" ic old-gone ina.neu
check "ina.neu: Webmail per SSO" loc webmail ina.neu
check "ina.neu: Link ein zweites Mal" neg again ina.neu
check "ina.neu: eigenes Passwort und TOTP: invite nur mit --force" ic refuse-own ina.neu
echo "== Abgewiesen"
check "emil.alt: abgelaufener Link" sh -c "ssh $ssh_opts root@$ip 'python3 /root/e2e/invite-checks.py create emil.alt' && ssh $ssh_opts root@$ip 'ip netns exec extern env E2E_SOURCE=192.0.2.12 python3 /root/e2e/invite-checks.py expire emil.alt'"
check "emil.alt: widerrufener Link" neg revoke emil.alt
check "admin.test: Admin-Konto per CLI" ic admin-cli admin.test
check "emil.alt: nach der Einladung Admin geworden" neg admin-later emil.alt
# Vorher: Decisions für die Testadressen anzeigen (192.0.2.7 sammelt Fehlversuche aus den Formular-Prüfungen)
check "Decisions der Testadressen (nur Anzeige)" sut "cscli decisions list -o raw | grep -E '192\\.0\\.2\\.(7|12|13)' || echo keine; true"
check "udo.test (must_change_password): Wechsel entfällt, Abbruch nach dem Passwort, Link führt zum TOTP" sut "ip netns exec extern env E2E_SOURCE=192.0.2.13 python3 /root/e2e/invite-checks.py must-change udo.test"
check "udo.test: Anmeldung an Authelia (eigenes Passwort, neuer TOTP)" ic login udo.test
check "Raten von Links: CrowdSec sperrt" ic bruteforce
check "Rate-Limit von havora-proxy (429)" ic ratelimit
check "Token nie im Protokoll von Caddy (Port 80, Rate-Limit)" ic log-redact
check "Einladung als PDF (emil.alt)" ic pdf emil.alt
check "Kein Token, Passwort, Schlüssel im Journal" ic journal
check "Idempotenz" idempotent

echo "== Neustart"
sut "systemctl reboot" 2>/dev/null
check "Testserver wieder erreichbar" wait_sut
check "rpool/hv entsperrt" sut "timeout 180 sh -c 'until test \$(zfs get -H -o value keystatus rpool/hv) = available; do sleep 3; done'"
check "Willkommensseite nach Neustart aktiv" wait_unit havora-identity-invite.service 480 hv-identity
check "alle healthy" healthy_wait "$all"
mc smtp >/dev/null 2>&1
check "Namespaces extern und lan nach Neustart" mc netze
check "Zweite Quelladresse nach Neustart" extra_ips
check "Dienst nach Neustart" ic service
check "emil.alt: Einladung aus dem PDF (vor dem Neustart) einlösen" ix redeem emil.alt
check "emil.alt: Anmeldung an Authelia" ic login emil.alt
check "ina.neu: Anmeldung nach Neustart" ic login ina.neu
check "ina.neu: Webmail per SSO nach Neustart" loc webmail ina.neu
check "Kein Geheimnis im Journal nach Neustart" ic journal
check "Idempotenz nach Neustart" idempotent

remove_vm
echo "== Ergebnis: $failed Fehler"
[ "$failed" -eq 0 ]
