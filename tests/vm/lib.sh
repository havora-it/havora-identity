#!/bin/sh
# Befehle für die Gegenseite werden bewusst lokal zusammengesetzt
# shellcheck disable=SC2029,SC2086,SC2154
# Gemeinsame Teile von run-e2e.sh und invite-run.sh (per "." eingebunden):
# Testserver in der Minimal-Ausstattung wie freehold-vm
# proxmox/run-minimal.sh (bashclub OS aus der ISO, Pebble/Knot und
# Namespaces aus minimal/checks.sh), havora-identity aus <eingabe>, die
# übrigen lokal gebauten Pakete aus <eingabe>, Zusatzpakete aus
# havora-testing (Pulp über den apt-Cache).
#
# Erwartet: input, vmid, ip, mac, out; setzt failed, ssh_opts, infra, domain
infra=10.91.0.20
domain=e2e.example.org
apt_uri=${CROWDSEC_APT_URI:-https://repo.bashclub.org/havora/thirdparty-testing}
failed=0
ssh_opts="-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5"
sut() { timeout 900 ssh $ssh_opts "root@$ip" "cd /; $*"; }
sut_long() { timeout 3600 ssh $ssh_opts "root@$ip" "cd /; $*"; }
infra() { timeout 300 ssh $ssh_opts "debian@$infra" "$@"; }
check() {
	name=$1
	shift
	if "$@" >"$out-check.txt" 2>&1; then
		echo "OK     $name"
		grep '^OK ' "$out-check.txt" | sed 's/^OK /       /'
	else
		echo "FEHLER $name"
		sed 's/^/       /' "$out-check.txt" | tail -40
		failed=$((failed + 1))
	fi
}
# Prüfungen aus freehold-vm proxmox/minimal/checks.sh auf dem Testserver
mc() { sut "E2E_DOMAIN=$domain bash /root/e2e/checks.sh $*"; }
wait_sut() {
	sleep 15
	for _ in $(seq 60); do sut true 2>/dev/null && return 0; sleep 5; done
	return 1
}
# wait_unit <unit> <sekunden> <dienstnutzer>: User-Dienst aktiv
# (Notify=healthy: erst gesund)
wait_unit() { sut "timeout $2 sh -c 'until systemctl --user -M $3@ is-active -q $1; do sleep 5; done'"; }
# idempotent: apply -n leer; sonst die geplanten Änderungen ohne Hinweise
idempotent() { sut "havora apply -n >/tmp/apply-n.txt 2>&1; grep -qx 'Keine Änderungen.' /tmp/apply-n.txt || { grep -v -e '^WARNUNG' -e '^HINWEIS' /tmp/apply-n.txt | head -40; exit 1; }"; }
# healthy "<dienst>/<komponente> …": genau diese Container (ohne Einmal-
# Container) aktiv und healthy, laut havora status --json
healthy() {
	sut "havora status --json" | python3 -c '
import json, sys
want = set(tuple(w.split("/")) for w in sys.argv[1].split())
seen = set()
for c in json.load(sys.stdin)["containers"]:
    if c["oneshot"]:
        continue
    if c["active_state"] == "active" and c["health"] == "healthy":
        seen.add((c["service"], c["component"]))
missing = want - seen
print("healthy:", ", ".join(sorted(f"{s}/{c}" for s, c in seen)))
if missing:
    print("nicht healthy:", sorted(missing))
    sys.exit(1)' "$1"
}
healthy_wait() {
	for _ in $(seq 40); do healthy "$1" >/dev/null 2>&1 && break; sleep 10; done
	healthy "$1"
}
answers() { sut "python3 -c 'import sys, yaml; p=\"/var/lib/havora/havora.yaml\"; d=yaml.safe_load(open(p)); $1; open(p, \"w\").write(yaml.safe_dump(d, allow_unicode=True, sort_keys=False))'"; }
remove_vm() {
	[ "$keep" = --keep ] && return 0
	qm stop "$vmid" >/dev/null 2>&1
	qm destroy "$vmid" --purge >/dev/null
	echo "== VM $vmid gelöscht"
}

# setup <zusatzpakete> [<anhang>]: VM aufsetzen, Pakete aus <eingabe> und
# <zusatzpakete> aus havora-testing installieren; <anhang> (Datei in
# <eingabe>) an die Antwortdatei hängen. Bricht bei Fehlern im Aufbau ab.
setup() {
	echo "== VM $vmid ($ip) mit bashclub OS aus der ISO"
	MEMORY=${MEMORY:-8192} PORT=${PORT:-8$((vmid % 1000))} sh "$input/bashclub-os-sut.sh" "$vmid" "$ip" "$mac" || { echo "Installation gescheitert"; exit 1; }
	wait_sut || { echo "Testserver nicht erreichbar"; exit 1; }
	thp=$(infra "sudo tang-show-keys" | head -1)
	disk=$(sut "ls /dev/disk/by-id/ | grep -m1 'drive-scsi1$'")
	sut "mkdir -p /root/e2e"
	scp $ssh_opts -q -r "$input"/* "root@$ip:/root/e2e/"
	sut "cp /root/e2e/crowdsec-apt-source.sh /root/e2e/havora-thirdparty.asc /root/e2e/identity-e2e.py /root/e2e/smtp-sink.py /root/ && cp /root/e2e/mail-e2e.py /root/ 2>/dev/null; true"
	check "Installer-Ersatz (rpool/hv, Tang, Test-Registry, Spiegel)" sut "CROWDSEC_APT_URI='$apt_uri' sh /root/e2e/sut-prepare.sh /dev/disk/by-id/$disk http://$infra $thp $infra"
	if [ -n "$1" ]; then
		check "Paketquelle havora-testing (Pulp über den apt-Cache)" sut "install -m 0644 /root/e2e/bashclub.asc /usr/share/keyrings/havora-testing.asc && echo 'Acquire::http::Proxy::192.168.221.6 \"http://$infra:3142\";' >/etc/apt/apt.conf.d/80havora-testing-proxy && echo 'deb [signed-by=/usr/share/keyrings/havora-testing.asc] http://192.168.221.6:8080/pulp/content/havora/testing trixie main' >/etc/apt/sources.list.d/havora-testing.list && apt-get -o DPkg::Lock::Timeout=300 update -qq 2>&1 | grep -v '^W:'; true"
	fi
	check "Testnetz: Pebble, Knot, Namespaces extern und lan" mc testnetz
	sut "sed -e 's/__TANG_THP__/$thp/' -e 's|^crowdsec:\$|crowdsec:\\n  apt: {uri: \"$apt_uri\"}|' /root/e2e/havora.yaml >/root/havora.yaml"
	[ -z "${2:-}" ] || sut "cat /root/e2e/$2 >>/root/havora.yaml"
	check "Antwortdatei (Wurzel der ACME-CA)" mc antwortdatei
	check "Pakete: <eingabe> lokal gebaut, dazu aus havora-testing: ${1:-nichts}" sut "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -qq -y /root/e2e/*.deb $1 ldap-utils krb5-user python3-pyotp zbar-tools poppler-utils >/dev/null && dpkg-query -W 'havora-*'"
	sut "dpkg-query -W 'havora-*'" | sed 's/^/       Stand: /'
	check "Test-Modul oidctest" mc modul
	if [ "$failed" -ne 0 ]; then
		echo "== Abbruch: Aufbau gescheitert ($failed Fehler)"
		remove_vm
		exit 1
	fi
}
