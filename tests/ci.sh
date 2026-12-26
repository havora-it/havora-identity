#!/bin/sh
# Lint, Tests, Paketbau und Installationstest in Debian (als root, verändert
# das System: nur in einem Wegwerf-Container). Aufruf aus
# tests/run-in-container.sh (podman) oder direkt im CI-Container.
# $1: Quellverzeichnis (Standard: dieses Repo)
set -eu
src=$(cd "${1:-$(dirname "$0")/..}" && pwd)
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends \
	build-essential shellcheck pyflakes3 gitleaks python3-pytest python3-jinja2 python3-jsonschema python3-yaml python3-qrcode python3-pyotp python3-cryptography poppler-utils zbar-tools debhelper devscripts lintian fakeroot >/dev/null
cp -a "$src" /build && cd /build
sh tests/lint.sh
dpkg-buildpackage -us -uc -b >/dev/null
lintian --fail-on error,warning ../havora-identity_*.deb
# havora.safefs (havora-core >= 0.79.0) aus dem Klon von freehold-core: für den
# Installationstest (havora-core ist ein Platzhalter) und die Tests
export HAVORA_CORE_LIB="${HAVORA_CORE_SRC:?HAVORA_CORE_SRC fehlt: Klon von freehold-core (havora.safefs)}"
# Platzhalter für havora-core, havora-firewall, havora-host, havora-proxy und havora-valkey (eigene Repos). Version ist
# die Mindestversion aus debian/control, damit eine angehobene Abhängigkeit
# den Installationstest nicht bricht
for p in havora-core havora-firewall havora-host havora-proxy havora-valkey; do
	v=$(sed -n "s/.*$p (>= \([^)]*\)).*/\1/p" debian/control | head -n1)
	mkdir -p /tmp/$p/DEBIAN
	printf "Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: Test <test@example.org>\nDescription: Platzhalter\n" $p "${v:-0.0.0}" > /tmp/$p/DEBIAN/control
	dpkg-deb -b /tmp/$p /tmp/$p.deb >/dev/null
done
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y /tmp/havora-core.deb /tmp/havora-firewall.deb /tmp/havora-host.deb /tmp/havora-proxy.deb /tmp/havora-valkey.deb >/dev/null
# Installation: Wrapper an den Debian-Pfaden, Debian-Samba wird verdrängt
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y ../havora-identity_*.deb >/dev/null
test "$(readlink -f /usr/bin/samba-tool)" = /usr/sbin/havora-samba-exec
test -f /etc/default/havora-identity
test -f /usr/share/havora/modules/identity/module.yaml
test -f /usr/share/havora/modules/identity/quadlet/havora-identity-samba.container
test -f /usr/share/havora/modules/identity/quadlet/havora-identity-authelia.container
test -x /usr/share/havora/modules/identity/bin/busy-open-files
test -x /usr/share/havora/modules/identity/scripts/accounts
test -x /usr/share/havora/modules/identity/scripts/mfa-guard
test -x /usr/share/havora/modules/identity/scripts/token-guard
test -x /usr/share/havora/modules/identity/scripts/session-end
test -x /usr/share/havora/modules/identity/scripts/users
test -x /usr/share/havora/modules/identity/scripts/reset-acl
test -x /usr/share/havora/modules/identity/scripts/password-policy
test -f /usr/share/havora/modules/identity/lib/havora_totp.py
test -f /usr/share/havora/modules/identity/lib/havora_sheet.py
test -f /usr/share/havora/modules/identity/invite/invite_server.py
test -f /usr/share/havora/modules/identity/invite/health.py
test -f /usr/share/havora/modules/identity/invite/static/invite.css
test -f /usr/share/havora/modules/identity/quadlet/havora-identity-invite.container
havora-identity user invite --help | grep -q -- --revoke
havora-identity user sheet --help | grep -q -- --regenerate
havora-identity credentials x 2>&1 | grep -q "keine Nutzerliste"
test -f /usr/lib/systemd/system/havora-identity-mfa-guard.timer
test -f /usr/lib/systemd/system/havora-identity-reset-acl.timer
test -f /usr/lib/systemd/system/havora-identity-certsync.timer
test -x /usr/share/havora/modules/identity/scripts/certsync
test -x /usr/share/havora/modules/identity/scripts/gpo
test -x /usr/share/havora/modules/identity/scripts/admx
test -f /usr/share/havora/modules/identity/admx/sources.json
test -d /etc/havora/gpo.d
test -f /usr/lib/systemd/system/havora-identity-gpo.path
test -f /usr/lib/systemd/system/havora-identity-admx.timer
test -f /usr/lib/systemd/system/havora-identity-dc-backup.timer
test -x /usr/share/havora/modules/identity/scripts/dc-backup
/usr/share/havora/modules/identity/scripts/dc-backup-status | grep -q '^2 "Identity_DC_Backup" - kein Archiv'
test ! -e /etc/systemd/system/timers.target.wants/havora-identity-dc-backup.timer
command -v msiextract >/dev/null
/usr/share/havora/modules/identity/scripts/gpo status | grep -q '^3 "Identity_GPO"'
test ! -e /etc/systemd/system/timers.target.wants/havora-identity-certsync.timer
samba-tool --version 2>&1 | grep -q "Dienstnutzer hv-identity fehlt"
apt-get install -s samba-common-bin | grep -q "^Remv havora-identity"
echo "Installationstest OK"
# legt Dienstnutzer und /run/user an, deshalb nach dem Installationstest.
# Einrichtungsblatt (havora.pdf aus havora-core): Quellbaum von
# freehold-core in HAVORA_CORE_SRC (Workflow), sonst übersprungen
PYTHONPATH="$HAVORA_CORE_SRC" HAVORA_TEST_CONTAINER=1 python3 -m pytest -q -rs tests
