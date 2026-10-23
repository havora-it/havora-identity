#!/bin/sh
# Lint, Tests und Paketbau in einem frischen Container debian:$SUITE
# (Standard trixie; die CI setzt SUITE je unterstützter Debian-Version).
set -eu
SUITE=${SUITE:-trixie}
cd "$(dirname "$0")/.."
exec podman run --rm -v "$PWD:/src:ro,Z" "docker.io/library/debian:$SUITE" sh -euc '
	apt-get update -qq
	DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends \
		build-essential shellcheck python3-pytest debhelper devscripts lintian fakeroot >/dev/null
	cp -a /src /build && cd /build
	shellcheck sbin/freehold-samba-exec module/scripts/provision tests/*.sh
	dpkg-buildpackage -us -uc -b >/dev/null
	lintian --fail-on error,warning ../freehold-identity_*.deb
	# Platzhalter für freehold-core und freehold-host (eigene Repos)
	for p in freehold-core freehold-host; do
		mkdir -p /tmp/$p/DEBIAN
		printf "Package: %s\nVersion: 0.3.0\nArchitecture: all\nMaintainer: Test <test@example.org>\nDescription: Platzhalter\n" $p > /tmp/$p/DEBIAN/control
		dpkg-deb -b /tmp/$p /tmp/$p.deb >/dev/null
	done
	DEBIAN_FRONTEND=noninteractive apt-get install -qq -y /tmp/freehold-core.deb /tmp/freehold-host.deb >/dev/null
	# Installation: Wrapper an den Debian-Pfaden, Debian-Samba wird verdrängt
	DEBIAN_FRONTEND=noninteractive apt-get install -qq -y ../freehold-identity_*.deb >/dev/null
	test "$(readlink -f /usr/bin/samba-tool)" = /usr/sbin/freehold-samba-exec
	test -f /etc/default/freehold-identity
	test -f /usr/share/freehold/modules/identity/module.yaml
	test -f /usr/share/freehold/modules/identity/quadlet/samba-dc.container
	samba-tool --version 2>&1 | grep -q "Dienstnutzer fo-identity fehlt"
	apt-get install -s samba-common-bin | grep -q "^Remv freehold-identity"
	echo "Installationstest OK"
	# legt Dienstnutzer und /run/user an, deshalb nach dem Installationstest
	FREEHOLD_TEST_CONTAINER=1 python3 -m pytest -q tests
'
