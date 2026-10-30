#!/bin/sh
# Befehle für die Gegenseite werden bewusst lokal zusammengesetzt
# shellcheck disable=SC2029,SC2086
# E2E havora-identity auf dem Proxmox der Sandbox (als root dort): frische
# VM mit bashclub OS aus der ISO, Pakete und Antwortdatei aus <eingabe>,
# havora apply, Samba + Authelia + SAMADCON healthy, Anmeldung mit AD-Konto
# und TOTP (Code per Test-SMTP), Forward-Auth, OIDC-Code-Flow mit PKCE,
# SAMADCON-Anmeldung, Hinweis ohne Relay, SAMADCON ab- und anschalten,
# Neustart. Danach VM löschen (--keep: behalten).
#
# Aufruf: run-e2e.sh <eingabe> [--keep]
# <eingabe>: *.deb (havora-core, havora-host, havora-firewall,
#   havora-identity), havora.yaml, secrets.yaml, identity-e2e.py,
#   smtp-sink.py, oidctest/module.yaml (aus tests/vm), sut-prepare.sh und
#   bashclub-os-sut.sh (aus freehold-vm/proxmox)
# VMID, IP, MAC, PORT: Test-VM und Port des Antwortdatei-Servers
# ALT=<verzeichnis mit *.deb>: Umstieg prüfen. Erst den alten Stand
#   (z. B. havora-identity 0.4.0 ohne Pod) installieren, anwenden und einen
#   AD-Nutzer anlegen, dann auf <eingabe> aktualisieren; der DC muss mit
#   denselben Daten weiterlaufen
set -u
input=$1
keep=${2:-}
vmid=${VMID:-9310}
ip=${IP:-10.91.0.210}
mac=${MAC:-52:54:00:91:02:10}
infra=10.91.0.20
alt=${ALT:-}
failed=0
out=/tmp/e2e-identity-$vmid
ssh_opts="-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5"
sut() { timeout 900 ssh $ssh_opts "root@$ip" "cd /; $*"; }
infra() { timeout 300 ssh $ssh_opts "debian@$infra" "$@"; }
check() {
	name=$1
	shift
	if "$@" >"$out-check.txt" 2>&1; then
		echo "OK     $name"
		grep '^OK ' "$out-check.txt" | sed 's/^OK /       /'
	else
		echo "FEHLER $name"
		sed 's/^/       /' "$out-check.txt" | tail -8
		failed=$((failed + 1))
	fi
}
wait_sut() {
	sleep 15
	for _ in $(seq 60); do sut true 2>/dev/null && return 0; sleep 5; done
	return 1
}
# wait_unit <unit> [sekunden]: User-Dienst von hv-identity aktiv (Notify=healthy: erst gesund)
wait_unit() { sut "timeout ${2:-300} sh -c 'until systemctl --user -M hv-identity@ is-active -q $1; do sleep 5; done'"; }
e2e() { sut "python3 /root/identity-e2e.py $*"; }
# Zeilen von havora status --json zu den Containern von identity
containers() { sut "havora status --json" | python3 -c '
import json, sys
for c in json.load(sys.stdin)["containers"]:
    if c["service"] == "identity" and not c["oneshot"]:
        print(c["component"], c["active_state"], c["health"], c["image"])'; }
healthy() {
	containers >"$out-containers.txt" || return 1
	cat "$out-containers.txt"
	for c in $1; do
		grep -q "^$c active healthy registry.havora-it.de/havora-identity/" "$out-containers.txt" || return 1
	done
	[ "$(wc -l <"$out-containers.txt")" -eq "$(echo $1 | wc -w)" ]
}
answers() { sut "python3 -c 'import sys, yaml; p=\"/var/lib/havora/havora.yaml\"; d=yaml.safe_load(open(p)); $1; open(p, \"w\").write(yaml.safe_dump(d, allow_unicode=True, sort_keys=False))'"; }

echo "== VM $vmid ($ip) mit bashclub OS aus der ISO"
PORT=${PORT:-8310} sh "$input/bashclub-os-sut.sh" "$vmid" "$ip" "$mac" || { echo "Installation gescheitert"; exit 1; }
wait_sut || { echo "Testserver nicht erreichbar"; exit 1; }

thp=$(infra "sudo tang-show-keys" | head -1)
disk=$(sut "ls /dev/disk/by-id/ | grep -m1 'drive-scsi1$'")
scp $ssh_opts -q "$input"/*.deb "$input/havora.yaml" "$input/secrets.yaml" "$input/sut-prepare.sh" \
	"$input/identity-e2e.py" "$input/smtp-sink.py" "root@$ip:/root/"
check "Installer-Ersatz (rpool/hv, Tang, Test-Registry)" sut "sh /root/sut-prepare.sh /dev/disk/by-id/$disk http://$infra $thp $infra"
sut "sed -i 's/__TANG_THP__/$thp/' /root/havora.yaml && install -m 0600 /root/havora.yaml /root/secrets.yaml /var/lib/havora/"
if [ -n "$alt" ]; then
	echo "== Umstieg: alter Stand aus $alt"
	sut "mkdir -p /root/alt"
	scp $ssh_opts -q "$alt"/*.deb "root@$ip:/root/alt/"
	# Der alte Stand kennt smtp und oidctest nicht (smtp steht am Ende der
	# Antwortdatei)
	sut "sed -e '/^smtp:/,\$d' -e 's/optional: \\[oidctest\\]/optional: []/' /root/havora.yaml >/root/havora.alt.yaml && install -m 0600 /root/havora.alt.yaml /var/lib/havora/havora.yaml"
	check "Alter Stand: Pakete installieren" sut "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -qq -y /root/alt/*.deb"
	check "Alter Stand: havora apply" sut "havora apply"
	check "Alter Stand: AD-Nutzer e2e-umstieg anlegen" sut "samba-tool user add e2e-umstieg --random-password >/dev/null && samba-tool user show e2e-umstieg --attributes=objectGUID | grep '^objectGUID:' >/root/e2e-umstieg.guid && test -s /root/e2e-umstieg.guid"
	[ "$failed" -eq 0 ] || { echo "== Abbruch: alter Stand gescheitert ($failed Fehler)"; exit 1; }
	sut "install -m 0600 /root/havora.yaml /var/lib/havora/havora.yaml"
fi
check "Pakete installieren" sut "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -qq -y /root/*.deb ldap-utils"
# Test-Modul mit OIDC-Client (erst nach dem alten Stand: dessen havora-core
# kennt oidc_clients als Objekte nicht)
sut "mkdir -p /usr/share/havora/modules/oidctest"
scp $ssh_opts -q "$input/oidctest/module.yaml" "root@$ip:/usr/share/havora/modules/oidctest/module.yaml"
[ "$failed" -eq 0 ] || { echo "== Abbruch: Aufbau gescheitert ($failed Fehler)"; exit 1; }

echo "== Einrichtung"
check "havora validate ohne Warnung zu SMTP" sh -c "ssh $ssh_opts root@$ip 'havora validate' 2>&1 | tee /dev/stderr | grep -q '^OK' && ! ssh $ssh_opts root@$ip 'havora validate' 2>&1 | grep -E -q ' (smtp|identity/authelia/smtp):'"
check "havora apply" sut "havora apply"
check "Idempotenz: apply -n leer" sut "havora apply -n | grep -qx 'Keine Änderungen.'"
check "Samba, Authelia, SAMADCON healthy (havora status --json)" healthy "samba authelia samadcon"
if [ -n "$alt" ]; then
	check "Umstieg: AD-Nutzer e2e-umstieg mit derselben objectGUID" sut "samba-tool user show e2e-umstieg --attributes=objectGUID | grep '^objectGUID:' | cmp - /root/e2e-umstieg.guid"
	check "Umstieg: Samba im Pod havora-identity" sut "runuser -u hv-identity -- env XDG_RUNTIME_DIR=/run/user/\$(id -u hv-identity) podman ps --filter name=^havora-identity-samba\$ --format '{{.PodName}}' | grep -qx havora-identity"
fi
sut "havora status" >"$out-status.txt" 2>&1
sed 's/^/       /' "$out-status.txt"
check "Status (Checkmk) nichts WARN/CRIT" sut "! /usr/lib/check_mk_agent/local/havora | grep -E '^[123] '"
check "Ports: Authelia und SAMADCON nur auf 127.0.0.1" sut "ss -Htlnp | grep -E ':(9091|9443) ' | awk '{print \$4}' | sort | tr '\\n' ' ' | grep -qx '127.0.0.1:9091 127.0.0.1:9443 '"
check "Authelia von außen nicht erreichbar" infra "! timeout 5 bash -c '</dev/tcp/$ip/9091'"
check "OIDC-Client des Moduls oidctest in Authelia, Secret als Hash" sut "grep -q 'client_id: havora-e2e' /srv/hv/identity/authelia/configuration.yml && grep -qF 'client_secret: \"\$pbkdf2-sha512\$' /srv/hv/identity/authelia/configuration.yml && test \$(stat -c %a /srv/hv/identity/authelia/configuration.yml) = 600"
sut "systemd-run --unit=e2e-smtp-sink python3 /root/smtp-sink.py 10.77.0.1 1025 /root/smtp-sink" >/dev/null 2>&1

echo "== Authelia"
check "Dienstkonto havora-authelia" e2e service-account
check "LDAP-Lesekonto havora-ldap-e2e (oidctest): lesen, nicht schreiben, keine Anmeldung" e2e ldap-account e2e
check "AD-Nutzer anlegen" e2e users
check "Erste Anmeldung: Passwort, Code per Mail, TOTP einrichten, Anmeldung mit TOTP" e2e totp
check "TOTP für e2e-bert" e2e totp-bert
check "Forward-Auth (admin): ohne Anmeldung, mit 2FA, nur Passwort" e2e forward-auth
check "Forward-Auth: Nicht-Admin an admin abgewiesen, an anderer Adresse zugelassen" e2e forward-auth-deny
check "OIDC: Code-Flow mit PKCE, Token, userinfo" e2e oidc

echo "== SAMADCON"
check "SAMADCON: Anmeldeseite, Anmeldung mit AD-Konto" e2e samadcon

echo "== Ohne SMTP-Relay"
sut "cp /var/lib/havora/havora.yaml /root/havora.yaml.mit-relay"
answers 'del d["smtp"]'
check "validate warnt (smtp)" sh -c "ssh $ssh_opts root@$ip 'havora validate' 2>&1 | grep -q '^WARNUNG smtp: kein SMTP-Relay'"
check "apply ohne Relay" sut "havora apply"
check "status zeigt den Hinweis, Checkmk WARN" sut "havora status | grep -q 'WARNUNG smtp' && /usr/lib/check_mk_agent/local/havora | grep -q '^1 \"Havora Konfiguration\".*Hinweis: smtp'"
check "status --json: Konfiguration WARN" sut "havora status --json | python3 -c 'import json,sys; d=json.load(sys.stdin); c=[x for x in d[\"checks\"] if x[\"id\"]==\"config\"][0]; sys.exit(c[\"state\"]!=1)'"
check "Code landet in notification.txt" sut "python3 -c '
import sys; sys.path.insert(0, \"/root\")
import importlib.util as u
s = u.spec_from_file_location(\"e\", \"/root/identity-e2e.py\"); e = u.module_from_spec(s); s.loader.exec_module(e)
x = e.login(\"e2e-bert\"); x.api(\"POST\", \"/api/user/session/elevation\")
' && sleep 2 && grep -q 'ONE-TIME CODE' /srv/hv/identity/authelia/notification.txt"
sut "install -m 0600 /root/havora.yaml.mit-relay /var/lib/havora/havora.yaml"
check "Relay wieder eingetragen, apply, Status ohne WARN" sut "havora apply && ! /usr/lib/check_mk_agent/local/havora | grep -E '^[123] '"

echo "== SAMADCON abschalten und wieder an"
answers 'd["identity"].setdefault("samadcon", {})["enabled"] = False'
check "apply: SAMADCON entfernt, Port 9443 frei" sut "havora apply && ! ss -Htln | grep -q ':9443 ' && ! ls /etc/containers/systemd/users/\$(id -u hv-identity)/ | grep -q samadcon"
check "Samba und Authelia healthy, ohne SAMADCON" healthy "samba authelia"
answers 'd["identity"]["samadcon"]["enabled"] = True'
check "apply: SAMADCON wieder da" sut "havora apply"
check "Samba, Authelia, SAMADCON healthy" healthy "samba authelia samadcon"
check "Anmeldung mit TOTP nach Pod-Neustart" e2e login
check "Idempotenz: apply -n leer" sut "havora apply -n | grep -qx 'Keine Änderungen.'"

echo "== LDAP-Lesekonto: Modul ab- und wieder an"
check "module disable oidctest" sut "havora module disable oidctest"
check "havora-ldap-e2e deaktiviert, Bind abgewiesen" e2e ldap-disabled e2e
check "module enable oidctest" sut "havora module enable oidctest"
check "havora-ldap-e2e wieder aktiv, lesen ja, schreiben nein" e2e ldap-account e2e
check "Idempotenz: apply -n leer" sut "havora apply -n | grep -qx 'Keine Änderungen.'"

echo "== Neustart"
sut "systemctl reboot" 2>/dev/null
check "Testserver wieder erreichbar" wait_sut
check "rpool/hv entsperrt" sut "timeout 120 sh -c 'until test \$(zfs get -H -o value keystatus rpool/hv) = available; do sleep 3; done'"
check "Authelia nach Neustart aktiv (healthy)" wait_unit havora-identity-authelia.service 420
check "SAMADCON nach Neustart aktiv (healthy)" wait_unit havora-identity-samadcon.service 300
check "Samba, Authelia, SAMADCON healthy" healthy "samba authelia samadcon"
check "Status nach Neustart ohne WARN/CRIT" sut "! /usr/lib/check_mk_agent/local/havora | grep -E '^[123] '"
check "apply -n nach Neustart leer" sut "havora apply -n | grep -qx 'Keine Änderungen.'"
sut "systemd-run --unit=e2e-smtp-sink python3 /root/smtp-sink.py 10.77.0.1 1025 /root/smtp-sink" >/dev/null 2>&1
check "Anmeldung mit TOTP nach Neustart (SQLite erhalten)" e2e login
check "OIDC nach Neustart" e2e oidc
check "SAMADCON nach Neustart" e2e samadcon

if [ "$keep" != --keep ]; then
	qm stop "$vmid" >/dev/null 2>&1; qm destroy "$vmid" --purge >/dev/null
	echo "== VM $vmid gelöscht"
fi
echo "== Ergebnis: $failed Fehler"
[ "$failed" -eq 0 ]
