#!/bin/sh
# Eingabe für run-e2e.sh und invite-run.sh zusammenstellen (lokal, mit
# podman). Grundlage ist die Eingabe der Minimal-Ausstattung aus
# freehold-vm (proxmox/minimal/eingabe.sh: havora-core/-host, -firewall,
# -crowdsec, -identity, -proxy gebaut, Testnetz-Skripte); havora-identity
# und die Testdateien kommen danach aus diesem Repo im aktuellen Stand.
# Für invite-run.sh zusätzlich mail-e2e.py aus freehold-mail (Webmail per
# SSO) und der Schlüssel von havora-testing.
#
# Aufruf: eingabe.sh <arbeitsbereich> <ziel>
#   <arbeitsbereich>: Verzeichnis mit freehold-core, freehold-firewall,
#     freehold-crowdsec, freehold-identity, freehold-proxy, freehold-vm und
#     (für invite-run.sh) freehold-mail als Git-Repos
#   REF_CORE, REF_FIREWALL, REF_CROWDSEC, REF_PROXY, REF_VM, REF_MAIL: andere
#     Stände (Standard origin/main)
set -eu
ws=$(cd "$1" && pwd)
mkdir -p "$2"
out=$(cd "$2" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Eingabe der Minimal-Ausstattung aus dem Stand REF_VM von freehold-vm
mkdir -p "$work/vm"
git -C "$ws/freehold-vm" archive "${REF_VM:-origin/main}" | tar -x -C "$work/vm"
sh "$work/vm/proxmox/minimal/eingabe.sh" "$ws" "$out" >/dev/null

# havora-identity aus diesem Repo (Bau-Image von minimal/eingabe.sh)
image=$(sed -n 's/^image=//p' "$work/vm/proxmox/minimal/eingabe.sh")
rm -f "$out"/havora-identity_*.deb
mkdir -p "$work/deb"
podman run --rm -v "$repo:/src:ro,Z" -v "$work/deb:/out:Z" "$image" sh -c '
	set -e
	mkdir /b && cd /src && tar --exclude=./.git -cf - . | tar -xf - -C /b && cd /b
	dpkg-buildpackage -us -uc -b >/tmp/bau.log 2>&1 || { tail -20 /tmp/bau.log; exit 1; }
	cp ../*.deb /out/'
cp "$work/deb"/*.deb "$out/"
sed -i "s/^freehold-identity .*/freehold-identity $(git -C "$repo" rev-parse --short HEAD)$(git -C "$repo" diff --quiet HEAD || echo +lokal)/" "$out/staende.txt"

# Testdateien aus diesem Repo (ersetzen die aus REF_IDENTITY)
rm -rf "$out/oidctest"
cp -r "$here/oidctest" "$out/"
cp "$here/havora.yaml" "$here/havora-invite.yaml" "$here/identity-e2e.py" "$here/smtp-sink.py" \
	"$here/invite-checks.py" "$here/lib.sh" "$here/run-e2e.sh" "$here/invite-run.sh" "$out/"
if [ -d "$ws/freehold-mail" ]; then
	git -C "$ws/freehold-mail" show "${REF_MAIL:-origin/main}:tests/vm/mail-e2e.py" >"$out/mail-e2e.py"
fi
# Schlüssel der Paketquelle havora-testing (bashclub-Schlüssel, vorerst)
curl -fsSL -o "$out/bashclub.asc" https://apt.bashclub.org/gpg/bashclub.asc
ls "$out"
cat "$out/staende.txt"
