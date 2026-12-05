#!/bin/sh
# Befehle für die Gegenseite werden bewusst lokal zusammengesetzt
# shellcheck disable=SC2029,SC2086
# E2E havora-identity auf dem Proxmox der Sandbox (als root dort): frische
# VM mit bashclub OS aus der ISO in der Minimal-Ausstattung (havora-identity
# braucht havora-proxy), Aufbau aus lib.sh. havora apply, Samba + Authelia
# + SAMADCON + Caddy healthy, Anmeldung mit AD-Konto und TOTP (Code per
# Test-SMTP), Forward-Auth, OIDC-Code-Flow mit PKCE, SAMADCON-Anmeldung,
# Hinweis ohne Relay, SAMADCON ab- und anschalten, LDAP-Lesekonto,
# tägliches Backup des DC (zwei Läufe, Archiv ersetzt),
# Neustart. Danach VM löschen (--keep: behalten).
#
# Aufruf: run-e2e.sh <eingabe> [--keep]
# <eingabe>: aus tests/vm/eingabe.sh
# VMID, IP, MAC, PORT: Test-VM und Port des Antwortdatei-Servers
set -u
input=$(cd "$1" && pwd)
keep=${2:-}
vmid=${VMID:-9310}
ip=${IP:-10.91.0.210}
mac=${MAC:-52:54:00:91:02:10}
out=/tmp/e2e-identity-$vmid
# shellcheck source=tests/vm/lib.sh
. "$input/lib.sh"
e2e() { sut "python3 /root/identity-e2e.py $*"; }
all="identity/samba identity/authelia identity/samadcon identity/invite identity/invite-helper proxy/caddy"

setup ""

echo "== Einrichtung"
check "havora validate ohne Warnung zu SMTP" sh -c "ssh $ssh_opts root@$ip 'havora validate' 2>&1 | tee /dev/stderr | grep -q '^OK' && ! ssh $ssh_opts root@$ip 'havora validate' 2>&1 | grep -E -q ' smtp:'"
check "havora apply" sut_long "havora apply >/tmp/apply.txt 2>&1 || { grep -v -e '^  ' -e WARNUNG /tmp/apply.txt | tail -40; exit 1; }"
check "Idempotenz: apply -n leer" idempotent
check "Samba, Authelia, SAMADCON, Willkommensseite, Caddy healthy (havora status --json)" healthy_wait "$all"
check "Zertifikat von Pebble an sso und admin" mc cert
# Kette von Pebble statt Let's Encrypt: certsync übernimmt das Wildcard
# *.<realm> nur mit Wurzel im Zertifikatsspeicher des Systems (wie im
# Volllauf); sonst bleibt LDAPS selbst signiert und der Status WARN
check "Wurzel der Test-CA im Host, certsync: LDAPS mit Wildcard von Pebble" sut "cp /root/e2e-acme-root.pem /usr/local/share/ca-certificates/e2e-acme.crt && update-ca-certificates >/dev/null && timeout 420 sh -c 'until systemctl start havora-identity-certsync.service && echo | openssl s_client -connect 127.0.0.1:10636 -servername dc.ad.$domain -CAfile /root/e2e-acme-root.pem -verify_return_error 2>/dev/null | openssl x509 -noout -subject -issuer | tee /tmp/ldaps.txt | grep -q Pebble; do sleep 10; done' && sed 's/^/       /' /tmp/ldaps.txt"
sut "havora status" >"$out-status.txt" 2>&1
sed 's/^/       /' "$out-status.txt"
check "Wiederherstellungsschlüssel ausdrucken und bestätigen (sonst WARN)" mc recovery-ausdruck
check "Status (Checkmk) nichts WARN/CRIT" sut "! /usr/lib/check_mk_agent/local/havora | grep -v 'Havora Backup' | grep -E '^[123] '"
check "Ports: SAMADCON nur auf 127.0.0.1, Authelia ohne Port (ab 0.40.0)" sut "ss -Htlnp | grep -E ':(9091|9443) ' | awk '{print \$4}' | sort | tr '\\n' ' ' | grep -qx '127.0.0.1:9443 '"
check "SAMADCON 127.0.0.1:9443 nur für hv-proxy und root: nobody und hv-identity abgewiesen (ab 0.43.0)" sut "probe='import socket,sys; socket.create_connection((\"127.0.0.1\", 9443), timeout=5)'; ! runuser -u nobody -- python3 -c \"\$probe\" 2>/dev/null && ! runuser -u hv-identity -- python3 -c \"\$probe\" 2>/dev/null && runuser -u hv-proxy -- python3 -c \"\$probe\" && python3 -c \"\$probe\""
check "Authelia nur über den Unix-Socket (0750 hv-identity:hv-proxy, ACL hv-sso)" sut "test -S /run/havora-proxy/authelia/authelia.sock && test \"\$(stat -c '%a %U %G' /run/havora-proxy/authelia)\" = '750 hv-identity hv-proxy' && getfacl -p /run/havora-proxy/authelia | grep -qx 'group:hv-sso:--x'"
check "Authelia-Socket: nobody abgewiesen, Caddy (hv-proxy) erreicht ihn" sut "! runuser -u nobody -- python3 -c \"import socket; socket.socket(socket.AF_UNIX).connect('/run/havora-proxy/authelia/authelia.sock')\" 2>/dev/null && runuser -u hv-proxy -- python3 -c \"import socket; socket.socket(socket.AF_UNIX).connect('/run/havora-proxy/authelia/authelia.sock')\""
check "Authelia von außen nicht erreichbar" infra "! timeout 5 bash -c '</dev/tcp/$ip/9091'"
check "OIDC-Client des Moduls oidctest in Authelia, Secret als Hash" sut "grep -q 'client_id: havora-e2e' /srv/hv/identity/authelia/configuration.yml && grep -qF 'client_secret: \"\$pbkdf2-sha512\$' /srv/hv/identity/authelia/configuration.yml && test \$(stat -c %a /srv/hv/identity/authelia/configuration.yml) = 600"
mc smtp >/dev/null 2>&1

echo "== DC-Backup"
check "Dataset, Konto havora-backup, Timer; zwei Läufe: ein Archiv, ersetzt, Status OK" e2e dc-backup

echo "== Authelia"
check "Dienstkonto havora-authelia" e2e service-account
check "AD-Nutzer anlegen" e2e users
# Nach users: die Prüfung sucht e2e-anna
check "LDAP-Lesekonto havora-ldap-e2e (oidctest): lesen, nicht schreiben, keine Anmeldung" e2e ldap-account e2e
check "Erste Anmeldung: Passwort, Code per Mail, TOTP einrichten, Anmeldung mit TOTP" e2e totp
check "TOTP für e2e-bert" e2e totp-bert
check "Forward-Auth (admin): ohne Anmeldung, mit 2FA, nur Passwort" e2e forward-auth
check "Forward-Auth: Nicht-Admin an admin abgewiesen, an anderer Adresse zugelassen" e2e forward-auth-deny
check "Sitzungen in Valkey (Socket, Gruppe), überstehen Neustart von Authelia; 1h, kein Angemeldet bleiben" e2e session-valkey
check "OIDC: Code-Flow mit PKCE, Token, userinfo" e2e oidc
check "OIDC: Nutzer ohne Gruppe abgewiesen, Seite 'Kein Zugang' von havora-proxy (ab 0.27.0)" e2e oidc-denied

echo "== SAMADCON"
check "SAMADCON: Anmeldeseite, Anmeldung mit AD-Konto" e2e samadcon

echo "== Ohne SMTP-Relay"
sut "cp /var/lib/havora/havora.yaml /root/havora.yaml.mit-relay"
answers 'del d["smtp"]'
check "validate warnt (smtp)" sh -c "ssh $ssh_opts root@$ip 'havora validate' 2>&1 | grep -q '^WARNUNG smtp: kein SMTP-Relay'"
check "apply ohne Relay" sut_long "havora apply"
check "status zeigt den Hinweis, Checkmk WARN" sut "havora status | grep -q 'WARNUNG smtp' && /usr/lib/check_mk_agent/local/havora | grep -q '^1 \"Havora Konfiguration\".*Hinweis: smtp'"
check "status --json: Konfiguration WARN" sut "havora status --json | python3 -c 'import json,sys; d=json.load(sys.stdin); c=[x for x in d[\"checks\"] if x[\"id\"]==\"config\"][0]; sys.exit(c[\"state\"]!=1)'"
check "Code landet in notification.txt" sut "python3 -c '
import sys; sys.path.insert(0, \"/root\")
import importlib.util as u
s = u.spec_from_file_location(\"e\", \"/root/identity-e2e.py\"); e = u.module_from_spec(s); s.loader.exec_module(e)
x = e.login(\"e2e-bert\"); x.api(\"POST\", \"/api/user/session/elevation\")
' && sleep 2 && grep -q 'Bestätigungscode' /srv/hv/identity/authelia/notification.txt"
sut "install -m 0600 /root/havora.yaml.mit-relay /var/lib/havora/havora.yaml"
check "Relay wieder eingetragen, apply, Status ohne WARN" sut_long "havora apply && ! /usr/lib/check_mk_agent/local/havora | grep -v 'Havora Backup' | grep -E '^[123] '"

echo "== SAMADCON abschalten und wieder an"
answers 'd["identity"] = d.get("identity") or {}; d["identity"].setdefault("samadcon", {})["enabled"] = False'
check "apply: SAMADCON entfernt, Port 9443 frei" sut "havora apply && ! ss -Htln | grep -q ':9443 ' && ! ls /etc/containers/systemd/users/\$(id -u hv-identity)/ | grep -q samadcon"
check "Samba, Authelia, Caddy healthy, ohne SAMADCON" healthy_wait "identity/samba identity/authelia proxy/caddy"
answers 'd["identity"]["samadcon"]["enabled"] = True'
check "apply: SAMADCON wieder da" sut "havora apply"
check "alle healthy" healthy_wait "$all"
check "Anmeldung mit TOTP nach Pod-Neustart" e2e login
check "Idempotenz: apply -n leer" idempotent

echo "== LDAP-Lesekonto: Modul ab- und wieder an"
check "module disable oidctest" sut "havora module disable oidctest"
check "havora-ldap-e2e deaktiviert, Bind abgewiesen" e2e ldap-disabled e2e
check "module enable oidctest" sut "havora module enable oidctest"
check "havora-ldap-e2e wieder aktiv, lesen ja, schreiben nein" e2e ldap-account e2e
check "Idempotenz: apply -n leer" idempotent

echo "== Neustart"
sut "systemctl reboot" 2>/dev/null
check "Testserver wieder erreichbar" wait_sut
# Testaufbau übersteht den Neustart nicht: Namespaces extern und lan
# (192.0.2.1, 2001:db8:e2e::1, 192.168.77.1). Ohne sie fehlen diese eigenen
# Adressen in den Fakten (server_addresses), havora-internal im Caddyfile
# wiche ab und apply -n wäre nicht leer
check "Testnetz nach Neustart (Namespaces extern und lan)" mc netze
check "rpool/hv entsperrt" sut "timeout 180 sh -c 'until test \$(zfs get -H -o value keystatus rpool/hv) = available; do sleep 3; done'"
check "Authelia nach Neustart aktiv (healthy)" wait_unit havora-identity-authelia.service 480 hv-identity
check "SAMADCON nach Neustart aktiv (healthy)" wait_unit havora-identity-samadcon.service 300 hv-identity
check "alle healthy" healthy_wait "$all"
check "Status nach Neustart ohne WARN/CRIT" sut "! /usr/lib/check_mk_agent/local/havora | grep -v 'Havora Backup' | grep -E '^[123] '"
check "apply -n nach Neustart leer" idempotent
mc smtp >/dev/null 2>&1
check "Anmeldung mit TOTP nach Neustart (SQLite erhalten)" e2e login
check "OIDC nach Neustart" e2e oidc
check "SAMADCON nach Neustart" e2e samadcon

remove_vm
echo "== Ergebnis: $failed Fehler"
[ "$failed" -eq 0 ]
