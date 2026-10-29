# havora-identity

Repo `freehold-identity` (interner Codename, siehe `freehold-docs/architektur/repos.md`).

Verzeichnisdienst von Havora Workspace: Samba AD DC (rootless, Upstream-Stable im Image `havora-identity/samba`), später SAMADCON und Authelia.

Stand 0.4.0: Modul `identity` für `havora` (Samba AD DC als rootless Quadlet, auf VM geprüft) und Host-Wrapper für die Samba-Werkzeuge (ADR 0017). Noch offen:
- **Image:** `registry.havora-it.de/havora-identity/samba:4.24` aus `freehold-images` (Samba aus trixie-backports). Bis die eigene Registry steht, liegt es in der Test-Registry der Sandbox.
- **Zertifikat** für LDAPS (Let's Encrypt, ADR 0018).
- **GPOs** „Havora Zeit“ und „Havora Sicherheit“, Passwortrichtlinie.
- **Weitere Härtung** aus `dc-haertung.md` (nur die im Spike geprüften Werte sind aktiv).
- **Selfhosting mit IPv6** im LAN.

## Modul identity

`/usr/share/havora/modules/identity/`. `havora apply` legt an:

| Was | Wo |
|---|---|
| Dataset, Dienstnutzer `hv-identity` mit 4 194 304 subuids (Samba vergibt IDs ab 3 Mio.) | `rpool/hv/identity` → `/srv/hv/identity` |
| `smb.conf` mit Härtung (SMB 3.1.1 nur verschlüsselt, Kerberos nur AES, LDAP nur mit TLS, kein Druckdienst), Funktionsebene 2016 | `/srv/hv/identity/etc/smb.conf`, im Container `/etc/samba/smb.conf` |
| Samba-Daten | eigenes Dataset `rpool/hv/identity/lib` (recordsize 16K: TDB-Datenbanken, kleine Dateien) → `/srv/hv/identity/lib`, im Container `/var/lib/samba` |
| Cache | `/srv/hv/identity/cache`, im Container `/var/cache/samba` |
| Quadlets `havora-identity-samba-provision` (einmalig, solange `sam.ldb` fehlt) und `havora-identity-samba` | `/etc/containers/systemd/users/<UID>/` |
| Firewall: Samba-Ports nur intern, Umleitung der Standardports auf die hohen Ports | `/etc/havora/firewall.d/30-identity.nft` |
| chrony: `ntpsigndsocket` und AppArmor-Regel | `/etc/chrony/conf.d/samba.conf`, `/etc/apparmor.d/local/usr.sbin.chronyd` |

- **Netz:** Der Container sieht per `Network=pasta:-a,<IP>` nur die interne Adresse des Servers und trägt sie als A-Record von `dc.<realm>` ein. Das ist die LAN-IP in `access.internal_networks`, sonst die WireGuard-IP. Ohne das übernähme pasta die Adresse der Standardroute, auf einem VPS die öffentliche. Podman veröffentlicht die hohen Ports (10053, 10088 …, 13268/13269, RPC 50000–50100) auf dieser Adresse, der WireGuard-IP und `127.0.0.1`. nftables leitet die Standardports nur aus internen Netzen bzw. über interne Schnittstellen um, lokal erzeugten Verkehr ebenso. Loopback bleibt ausgenommen, sonst landete ein lokaler Resolver auf `127.0.0.53` bei Samba.
- **DNS-Forwarder:** unbound des Hosts über `169.254.1.3` (pasta `--map-host-loopback`), mit DNSSEC und DNS-over-TLS. Bei kaputtem DNSSEC antwortet Samba mit `NOERROR` ohne Daten statt `SERVFAIL`.
- **Provisionierung:** Skript `scripts/provision`, schreibgeschützt in den Container eingehängt. Leere eigene Konfigurationsdatei, Werte über die Umgebung und `--option` (`user.NTACL`, Funktionsebene, DNS-Forwarder). Das Admin-Passwort aus dem Secret `samba_admin` steht **nie auf einer Kommandozeile**, die jeder lokale Nutzer sehen könnte. Ablauf: `provision` ohne `--adminpass`, dann `setpassword` über stdin. Die Zeile mit Sambas Zufallspasswort wird aus der Ausgabe gefiltert und landet nicht im Journal. Übergabe per Env-Datei (0600).
- **Schutz vor neuer Domäne:** Provisionierung und DC starten nur mit eingehängtem `identity/lib` (`ConditionPathIsMountPoint`). Ein leerer Mountpoint provisionierte sonst still eine neue Domäne; in der Sandbox ist das bei einem Umzug passiert. `apply` meldet ein nicht eingehängtes Dataset ohnehin als Fehler.
- **Umzug bestehender Installationen** (vor 0.2.0 lag `lib` im Home): DC stoppen, `mv lib lib.alt`, `zfs create -o recordsize=16K <pool>/hv/identity/lib`, `rsync -aAXH --numeric-ids lib.alt/ lib/` (erhält `user.NTACL` und ACLs), `havora apply`. In der Sandbox geprüft: dieselbe Domäne (`whenCreated`), NT-ACLs auf sysvol intakt. `apply` verweigert das Dataset, solange `lib` noch Daten enthält.
- **Namen** nach dem Schema `havora-<dienst>-<komponente>` (`freehold-docs/architektur/repos.md`): Quadlet-Datei, Unit und Container heißen gleich, z. B. `havora-identity-samba.container` → `havora-identity-samba.service` → Container `havora-identity-samba`. Anzeigen: `havora status`, Journal: `havora logs identity-samba` (havora-core ≥ 0.7.0).
- **Umstieg von 0.3.x** (Units `samba-dc`, `samba-provision`, Image `havora-samba`): Nach dem Paket-Update erledigt `havora apply` den Wechsel. Es schreibt die neuen Quadlets, zieht das neue Image, stoppt `samba-dc.service` und `samba-provision.service`, entfernt deren Quadlets und Container und startet `havora-identity-samba`. Die Daten unter `/srv/hv/identity` bleiben, die Provisionierung wird übersprungen (`sam.ldb` vorhanden). Bis dahin läuft der alte DC weiter, und der Wrapper findet ihn noch unter dem alten Namen.
- **Healthcheck:** LDAP und SMB-Port. Pflichtregeln für Container erfüllt (`Notify=healthy`, `HealthOnFailure=kill`, Restart, `MemoryHigh=768M`, `MemoryMax=1G`).
- **Signiertes NTP:** Nach dem Start setzt `havora-identity-samba.service` eine ACL `u:_chrony:x` auf Home, `lib` und `ntp_signd`, nur zum Durchgehen. Unter Debian 13 prüft AppArmor die Verbindung von chronyd zum Socket noch nicht; die Regel steht trotzdem, damit eine Umstellung der Feature-ABI signiertes NTP nicht still abschaltet.

**VM-Test** auf `spike-zbm` (Sandbox, 2026-10-23) ✅, Realm `AD.SANDBOX.EXAMPLE.ORG`, Client `spike-client` im internen Netz. Erst mit Samba 4.22, dann mit 4.24.7: Domäne verworfen und neu provisioniert, keine Passwortzeile im Journal. Vorher lief eine 4.22-Domäne unverändert mit dem 4.24-Image an.
- **Provisionierung:** über `apply`, Funktionsebene 2016 sofort, Härtung aktiv (`testparm`), `apply -n` danach ohne Änderungen.
- **Vom Client:** DNS (SRV, A = LAN-IP, Forwarder, TCP), Kerberos (Ticket AES256), LDAPS Simple Bind, SMB 3.1.1 auf `netlogon`, SMB2 abgewiesen.
- **Signiertes NTP:** MS-SNTP-Anfrage im Windows-Format mit RID 1000 (`DC$`) → Antwort 68 Byte mit MAC.
- **Neustart:** entsperrt nach 10 s, Provisionierung übersprungen, DC nach 46 s healthy, Checkmk-Status grün.
- **Wrapper:** braucht `DBUS_SESSION_BUS_ADDRESS`, sonst scheitert `podman exec` an den cgroup-Rechten.

## Host-Wrapper

`samba-tool`, `smbstatus`, `smbcontrol`, `testparm`, `ldb*`, `wbinfo`, `net`, `pdbedit`, `smbpasswd`, `samba_dnsupdate`, `samba_kcc`, `samba_spnupdate` und `samba_upgradedns` liegen an ihren Debian-Pfaden als Verweise auf `/usr/sbin/havora-samba-exec`. Der Wrapper führt das Werkzeug als root per `podman exec` im Container `havora-identity-samba` des Dienstnutzers `hv-identity` aus. **Pfadargumente gelten im Container** (`/var/lib/samba/…`). Auf dem Host liegen die Daten nach Produktstandard unter `/srv/hv/identity/{etc,lib,cache}` (ADR 0017, Punkt 2).

```
samba-tool user list
ldbsearch -H /var/lib/samba/private/sam.ldb '(sAMAccountName=anna)'
printf '%s\n' 'Neu1!Passwort' 'Neu1!Passwort' | samba-tool user setpassword anna   # fragt zweimal
```

- Nur root. stdin geht vollständig in den Container: in Schleifen `</dev/null` anhängen (siehe `man havora-samba-exec`).
- Das Paket schließt `python3-samba`, `samba`, `samba-ad-dc`, `samba-common-bin`, `ldb-tools` und `winbind` aus (gleiche Pfade).
- Abweichender Nutzer oder Containername: `/etc/default/havora-identity`.

## Bauen und testen

```
tests/run-in-container.sh
```

Frischer `debian:trixie`-Container: shellcheck, Paketbau mit `dpkg-buildpackage`, lintian (Fehler und Warnungen brechen ab), Installation samt `Conflicts`, pytest mit Attrappen für `runuser` und `podman`.

Integrationstest von Hand auf dem Spike-DC (rootless, Samba 4.22, 2026-10-22) ✅: Installation verdrängt `python3-samba` und `samba-common-bin` (sonst nichts, `smbclient` bleibt); `samba-tool domain level show`, `testparm`, `smbstatus`, `ldbsearch -H /var/lib/samba/private/sam.ldb`, `samba-tool ntacl get <Host-Pfad>`, `wbinfo -p`, `net ads info`, `pdbedit -L`, Passwort per Pipe, Schleife mit `</dev/null`, Abweisung als Nicht-root, `man samba-tool`. Automatisiert folgt er als Szenario S10 in `freehold-vm`.

## Lizenz

AGPL-3.0-or-later
