# freehold-identity

Verzeichnisdienst von Freehold Office: Samba AD DC (rootless, Upstream-Stable im Image `freehold-samba`), später SAMADCON und Authelia.

Stand: erste Bausteine. Enthalten ist bisher nur der **Host-Wrapper für die Samba-Werkzeuge** (ADR 0017). Quadlet-Units, Templates (`smb.conf` mit Härtung nach `freehold-docs/betrieb/dc-haertung.md`), GPOs und `module.yaml` folgen.

## Host-Wrapper

`samba-tool`, `smbstatus`, `smbcontrol`, `testparm`, `ldb*`, `wbinfo`, `net`, `pdbedit`, `smbpasswd`, `samba_dnsupdate`, `samba_kcc`, `samba_spnupdate` und `samba_upgradedns` liegen an ihren Debian-Pfaden als Verweise auf `/usr/sbin/freehold-samba-exec`. Der Wrapper führt das Werkzeug als root per `podman exec` im Container `samba-dc` des Dienstnutzers `fo-identity` aus; `/etc/samba`, `/var/lib/samba` und `/var/cache/samba` sind innen und außen gleich eingehängt.

```
samba-tool user list
ldbsearch -H /var/lib/samba/private/sam.ldb '(sAMAccountName=anna)'
printf '%s\n' 'Neu1!Passwort' 'Neu1!Passwort' | samba-tool user setpassword anna   # fragt zweimal
```

- Nur root. stdin geht vollständig in den Container: in Schleifen `</dev/null` anhängen (siehe `man freehold-samba-exec`).
- Das Paket schließt `python3-samba`, `samba`, `samba-ad-dc`, `samba-common-bin`, `ldb-tools` und `winbind` aus (gleiche Pfade).
- Abweichender Nutzer oder Containername: `/etc/default/freehold-identity`.

## Bauen und testen

```
tests/run-in-container.sh
```

Frischer `debian:trixie`-Container: shellcheck, Paketbau mit `dpkg-buildpackage`, lintian (Fehler und Warnungen brechen ab), Installation samt `Conflicts`, pytest mit Attrappen für `runuser` und `podman`.

Integrationstest von Hand auf dem Spike-DC (rootless, Samba 4.22, 2026-10-22) ✅: Installation verdrängt `python3-samba` und `samba-common-bin` (sonst nichts, `smbclient` bleibt); `samba-tool domain level show`, `testparm`, `smbstatus`, `ldbsearch -H /var/lib/samba/private/sam.ldb`, `samba-tool ntacl get <Host-Pfad>`, `wbinfo -p`, `net ads info`, `pdbedit -L`, Passwort per Pipe, Schleife mit `</dev/null`, Abweisung als Nicht-root, `man samba-tool`. Automatisiert folgt er als Szenario S10 in `freehold-vm`.

## Lizenz

AGPL-3.0-or-later
