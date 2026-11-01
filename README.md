# havora-identity

Repo `freehold-identity` (interner Codename, siehe `freehold-docs/architektur/repos.md`).

Verzeichnisdienst von Havora Workspace: Samba AD DC (rootless, Upstream-Stable im Image `havora-identity/samba`), Authelia (Anmeldung, 2FA, OIDC, Forward-Auth) und SAMADCON (Verwaltung des AD), alle im Pod `havora-identity` des Dienstnutzers `hv-identity`.

Stand 0.5.0: Modul `identity` für `havora` (auf VM geprüft, siehe unten) und Host-Wrapper für die Samba-Werkzeuge (ADR 0017). Noch offen:
- **Images:** `registry.havora-it.de/havora-identity/{samba,authelia,samadcon}` aus `freehold-images`. Bis die eigene Registry steht, liegen sie in der Test-Registry der Sandbox.
- **Zertifikat** für LDAPS (Let's Encrypt, ADR 0018). Authelia und SAMADCON vertrauen bis dahin der von Samba erzeugten CA (`lib/private/tls/ca.pem`).
- **GPOs** „Havora Zeit“ und „Havora Sicherheit“ (die Passwortrichtlinie setzt ab 0.13.0 `scripts/password-policy`).
- **Weitere Härtung** aus `dc-haertung.md` (nur die im Spike geprüften Werte sind aktiv).
- **Selfhosting mit IPv6** im LAN.
- **Sprache der Anmeldeseite:** Authelia 4.39 richtet sich nach der Browsersprache (bzw. der Auswahl auf der Seite); eine Standardsprache lässt sich nicht festlegen (siehe Authelia, Sprache und Marke).
- **Route über havora-proxy** ist vorbereitet (`proxy.d`), aber noch nicht zusammen mit havora-proxy auf der VM geprüft.

## Antwortdatei

Alles ist optional; ohne Abschnitt gelten die Standardwerte. Beispiel mit SMTP-Relay (Abschnitt `smtp` von havora-core; ohne havora-mail senden alle Module direkt darüber, mit havora-mail ist es der Smarthost von Stalwart):

```yaml
domain:
  primary: muster.de
  # hostnames: {sso: login, admin: verwaltung}   # sonst sso.muster.de, admin.muster.de
customer:
  locale: de_DE                        # Sprache der Mails von Authelia: de_* deutsch, sonst englisch
smtp:                                  # ohne Relay: Mails in eine Datei, validate und status warnen
  host: smtp.provider.example
  port: 587                            # Standard nach encryption: 587, 465, 25
  encryption: starttls                 # starttls | tls | none
  username: havora@muster.de
  password: secret:smtp_password       # Wert in secrets.yaml
  sender: noreply@muster.de            # Standard noreply@<domain.primary>; Authelia: "Anmeldung <…>"
  # senders: {identity: "Anmeldung <sso@muster.de>"}   # Absender nur für Authelia
identity:
  # realm: ad.muster.de                # Standard ad.<domain.primary>; nach der Einrichtung fest
  authelia:
    admin_groups: [Domain Admins]      # Zugang zu admin.<domain>
    consent: pre-configured            # OIDC-Zustimmung einmal je Anwendung (ein Jahr), explicit | implicit
    log_level: info
  samadcon:
    enabled: true                      # false: Container weg, Daten bleiben
    language: de
users:                                 # Startbestand (Abschnitt von havora-core, siehe unten)
  - {username: anna.muster, given_name: Anna, surname: Muster, admin: true}
  - {username: ben.beispiel, given_name: Ben, surname: Beispiel,
     must_change_password: true}       # Wechsel bei der ersten Anmeldung (nur beim Anlegen, havora-core ≥ 0.16.0)
```

`secrets.yaml`:

```yaml
smtp_password: "…"
```

## Modul identity

`/usr/share/havora/modules/identity/`. `havora apply` legt an:

| Was | Wo |
|---|---|
| Dataset, Dienstnutzer `hv-identity` mit 4 194 304 subuids (Samba vergibt IDs ab 3 Mio.) | `rpool/hv/identity` → `/srv/hv/identity` |
| `smb.conf` mit Härtung (SMB 3.1.1 nur verschlüsselt, Kerberos nur AES, LDAP nur mit TLS, kein Druckdienst), Funktionsebene 2016 | `/srv/hv/identity/etc/smb.conf`, im Container `/etc/samba/smb.conf` |
| Samba-Daten | eigenes Dataset `rpool/hv/identity/lib` (recordsize 16K: TDB-Datenbanken, kleine Dateien) → `/srv/hv/identity/lib`, im Container `/var/lib/samba` |
| Cache | `/srv/hv/identity/cache`, im Container `/var/cache/samba` |
| Quadlets `havora-identity-samba-provision` (einmalig, solange `sam.ldb` fehlt) und `havora-identity-samba` | `/etc/containers/systemd/users/<UID>/` |
| Firewall: Samba-Ports nur intern, DNAT der Standardports auf die hohen Ports der Dienst-Adresse | `/etc/havora/firewall.d/30-identity.nft` |
| CrowdSec: Anmeldungen an Authelia aus dem Journal (nur mit havora-crowdsec), Hub-Collection `LePresidente/authelia` (installiert `havora-crowdsec sync`) | `/etc/crowdsec/acquis.d/havora-identity.yaml`, `module/crowdsec/hub.txt` |
| chrony: `ntpsigndsocket` und AppArmor-Regel | `/etc/chrony/conf.d/samba.conf`, `/etc/apparmor.d/local/usr.sbin.chronyd` |
| Pod `havora-identity` (gemeinsames Netz, alle Ports) | `havora-identity.pod` |
| Dienstkonto `havora-authelia` im AD (Einmal-Container `havora-identity-samba-accounts`), Passwort aus dem Secret `authelia_ldap`; Recht „Kennwort zurücksetzen“ an normalen Nutzerkonten (ab 0.12.0, Admins und Dienstkonten ausgenommen, Timer `havora-identity-reset-acl`) | `/srv/hv/identity/accounts.env` (0600) |
| Nutzer aus dem Abschnitt `users` der Antwortdatei mit Erstpasswort (Secrets `user_<name>`, ab 0.11.0) | `/srv/hv/identity/users.json` (0600) |
| LDAP-Lesekonten `havora-ldap-<name>` der Module (`ldap_accounts`, havora-core ≥ 0.10.3), Passwörter aus den Secrets `ldap_<name>` | `/srv/hv/identity/ldap-accounts` (0600) |
| Authelia: Konfiguration (0600, mit Secrets), SQLite, Hinweisdatei | Dataset `rpool/hv/identity/authelia` (16K) → `/srv/hv/identity/authelia`, im Container `/config` |
| SAMADCON: Zertifikat, Cache, Daten, Audit-Log | Dataset `rpool/hv/identity/samadcon` → `/srv/hv/identity/samadcon/{tls,cache,data,logs}` |
| Routen für havora-proxy (sobald installiert): `sso.<domain>` öffentlich, SAMADCON an der Wurzel von `admin.<domain>` mit Authelia davor | `/etc/havora/proxy.d/identity.caddy`, `/etc/havora/proxy.d/admin/identity.caddy` |

- **Netz (Pod):** Samba, Authelia und SAMADCON teilen den Netz-Namespace des Pods `havora-identity` (`PodmanArgs=--share=net`: Hostname und IPC bleiben je Container, Samba heißt `dc`). Für Authelia und SAMADCON ist der DC damit lokal: DNS (`DNS=127.0.0.1`, der DC selbst, alles andere über seinen Forwarder), Kerberos und LDAP ohne Umweg über den Host. Der Pod sieht per `Network=pasta:-a,<IP>` nur die interne Adresse des Servers, Samba trägt sie als A-Record von `dc.<realm>` ein. Das ist die LAN-IP in `access.internal_networks`, sonst die WireGuard-IP. Ohne das übernähme pasta die Adresse der Standardroute, auf einem VPS die öffentliche. Podman veröffentlicht die hohen Ports (10053, 10088 …, 13268/13269, RPC 50000–50100) nur auf dieser Dienst-Adresse und `127.0.0.1`, nie auf einer öffentlichen Adresse, dazu nur auf `127.0.0.1` Authelia (9091) und SAMADCON (9443 → 8443) für havora-proxy. nftables leitet Pakete an die Standardports per **DNAT auf die Dienst-Adresse** um, und zwar nur über interne Schnittstellen (`wg0`) bzw. aus `access.internal_networks`, gleich an welcher eigenen Adresse sie ankommen. Damit ist Samba auf allen internen Schnittstellen erreichbar, auch über eine zweite Netzwerkkarte im LAN und über WireGuard, wenn die Dienst-Adresse die LAN-IP ist. Nur IPv4 (intern vorerst nur IPv4). Eine spätere Auswahl der Netzwerkkarten wäre eine weitere Quelle in `templates/identity.nft.j2`. Lokal erzeugter Verkehr geht per `redirect` auf `127.0.0.1`. Loopback bleibt ausgenommen, sonst landete ein lokaler Resolver auf `127.0.0.53` bei Samba. Ändert sich der Pod (etwa SAMADCON an oder aus, ein Port mehr), startet `apply` ihn mit allen Containern neu; der DC ist dann rund eine Minute nicht erreichbar.
- **DNS-Forwarder:** unbound des Hosts über `169.254.1.3` (pasta `--map-host-loopback`), mit DNSSEC und DNS-over-TLS. Bei kaputtem DNSSEC antwortet Samba mit `NOERROR` ohne Daten statt `SERVFAIL`.
- **Provisionierung:** Skript `scripts/provision`, schreibgeschützt in den Container eingehängt. Leere eigene Konfigurationsdatei, Werte über die Umgebung und `--option` (`user.NTACL`, Funktionsebene, DNS-Forwarder). Das Admin-Passwort aus dem Secret `samba_admin` steht **nie auf einer Kommandozeile**, die jeder lokale Nutzer sehen könnte. Ablauf: `provision` ohne `--adminpass`, dann `setpassword` über stdin. Die Zeile mit Sambas Zufallspasswort wird aus der Ausgabe gefiltert und landet nicht im Journal. Übergabe per Env-Datei (0600).
- **Schutz vor neuer Domäne:** Provisionierung und DC starten nur mit eingehängtem `identity/lib` (`ConditionPathIsMountPoint`). Ein leerer Mountpoint provisionierte sonst still eine neue Domäne; in der Sandbox ist das bei einem Umzug passiert. `apply` meldet ein nicht eingehängtes Dataset ohnehin als Fehler.
- **Umzug bestehender Installationen** (vor 0.2.0 lag `lib` im Home): DC stoppen, `mv lib lib.alt`, `zfs create -o recordsize=16K <pool>/hv/identity/lib`, `rsync -aAXH --numeric-ids lib.alt/ lib/` (erhält `user.NTACL` und ACLs), `havora apply`. In der Sandbox geprüft: dieselbe Domäne (`whenCreated`), NT-ACLs auf sysvol intakt. `apply` verweigert das Dataset, solange `lib` noch Daten enthält.
- **Namen** nach dem Schema `havora-<dienst>-<komponente>` (`freehold-docs/architektur/repos.md`): Quadlet-Datei, Unit und Container heißen gleich, z. B. `havora-identity-samba.container` → `havora-identity-samba.service` → Container `havora-identity-samba`. Anzeigen: `havora status`, Journal: `havora logs identity-samba` (havora-core ≥ 0.7.0).
- **Umstieg von 0.3.x** (Units `samba-dc`, `samba-provision`, Image `havora-samba`): Nach dem Paket-Update erledigt `havora apply` den Wechsel. Es schreibt die neuen Quadlets, zieht das neue Image, stoppt `samba-dc.service` und `samba-provision.service`, entfernt deren Quadlets und Container und startet `havora-identity-samba`. Die Daten unter `/srv/hv/identity` bleiben, die Provisionierung wird übersprungen (`sam.ldb` vorhanden). Bis dahin läuft der alte DC weiter, und der Wrapper findet ihn noch unter dem alten Namen.
- **Dienstkonten** (Einmal-Container `havora-identity-samba-accounts`, Skript `scripts/accounts`, läuft vor jedem Start von Authelia): `havora-authelia` für Authelia und ab 0.8.0 je Modul ein **LDAP-Lesekonto** `havora-ldap-<name>` (Entscheidung Thorsten 2026-10-30), angefordert in `module.yaml` mit `ldap_accounts: [{name: mail}]` (havora-core ≥ 0.10.3, Vertrag im README von havora-core). Jedes Konto:
  - ist ein einfacher Domänenbenutzer: Lesen darf jeder angemeldete Benutzer, mehr braucht kein Dienst (einzige Ausnahme ab 0.12.0: `havora-authelia` darf Passwörter normaler Nutzer zurücksetzen, siehe Authelia);
  - bekommt sein Passwort aus dem Secret (`authelia_ldap` bzw. `ldap_<name>`, von `apply` erzeugt), gesetzt über stdin und nur, wenn es sich geändert hat (Prüfwert neben `sam.ldb`, sonst stiege `pwdLastSet` bei jedem Start); das Passwort läuft nie ab;
  - ist Mitglied der Gruppe `havora-service-accounts`, die Authelia nicht anmelden lässt (`users_filter`); Module sollten sie in ihren Anmeldefiltern ebenso ausschließen (`(!(memberOf=CN=havora-service-accounts,CN=Users,<base_dn>))`);
  - meldet sich nie an Diensten an: Authelia (und damit jedes Modul per OIDC) schließt die Gruppe aus. Eine Sperre für die Anmeldung an Windows-Rechnern fehlt noch: `userWorkstations` prüft Samba auch beim LDAP-Bind (Fehler 531, im E2E gesehen); bleibt „Lokal anmelden verweigern“ per GPO für die Gruppe (offen; Domain-Join ist bei VPS ohnehin aus, ADR 0014);
  - darf sein eigenes Konto nicht ändern: ein verweigernder Eintrag für SELF (`(D;;WPSWCR;;;PS)`, Schreiben von Eigenschaften, geprüfte Schreibrechte, erweiterte Rechte wie Passwort ändern) hebt die Vorgabe des AD auf (dort darf jeder Benutzer z. B. Telefon und Adresse an sich selbst ändern).

  Nennt kein aktives Modul ein `havora-ldap-*` mehr (Modul abgeschaltet oder Paket entfernt), **deaktiviert** das Skript das Konto; gelöscht wird es nicht, das Secret bleibt. Wird das Modul wieder aktiv, ist das Konto wieder aktiv. Die Liste mit Passwörtern rendert `apply` nach `/srv/hv/identity/ldap-accounts` (0600); ändert sie sich, startet Authelia neu und mit ihm das Skript, und zwar (havora-core ≥ 0.10.3) bevor die Container späterer Module starten. Im Modul liefert `ldap_account()` DN, Passwort und `ldaps://dc.<realm>:10636`.
- **Nutzer aus der Antwortdatei** (ab 0.11.0, Skript `scripts/users`, im selben Lauf direkt nach den Dienstkonten, also vor jedem Start von Authelia; Entscheidung Thorsten 2026-11-01). Der Abschnitt `users` ist nur der **Startbestand, das AD ist führend**:
  - Fehlt ein Konto, wird es angelegt: `sAMAccountName` und CN = `username`, `givenName`, `sn`, `displayName` (Standard `<given_name> <surname>`), `mail` (Standard `<username>@<domain.primary>`). Das Erstpasswort erzeugt `apply` als Secret `user_<username>` (32 Zeichen, havora-core ≥ 0.15.0, `user_passwords` in `module.yaml`); steht es in `secrets.yaml`, gilt dieser Wert. Gesetzt wird es nur beim Anlegen.
  - **Passwortwechsel bei der ersten Anmeldung** (ab 0.14.0, Entscheidung Thorsten 2026-11-01, siehe „Erstpasswort und Passwortwechsel“): standardmäßig **nicht** beim Anlegen, denn der Admin richtet mit dem Erstpasswort zuerst die Geräte ein und setzt den Zwang danach mit `havora-identity user must-change <name>`. Mit `users[].must_change_password: true` setzt der Abgleich `pwdLastSet=0` gleich nach dem Anlegen (für Umgebungen, in denen der Admin keine Geräte einrichtet). Nur beim Anlegen; für bestehende Konten gilt der Befehl.
  - **Attribute** (Vor-, Nachname, Anzeigename, Mail) setzt der Abgleich, wenn sich der Wert **in der Antwortdatei** geändert hat (beim ersten Abgleich, wenn er abweicht). Wer ein Attribut im AD ändert (SAMADCON), behält es, solange die Antwortdatei gleich bleibt.
  - **Gruppen** (`groups`, `admin: true` = `Domain Admins`): Mitgliedschaften, die in der Antwortdatei neu dazukommen, werden hinzugefügt, fehlende Gruppen als globale Sicherheitsgruppen angelegt. **Entfernt wird nie**, weder aus der Antwortdatei noch durch den Abgleich; ein Austritt geschieht im AD und bleibt bestehen.
  - **Nie gelöscht oder deaktiviert:** Konten, die nicht (mehr) in der Antwortdatei stehen, bleiben unberührt, ihr Secret ebenso.
  - Ein Konto, das havora angelegt hat und das **im AD gelöscht** wurde, legt der Abgleich **nicht neu an** (sonst käme ein ausgeschiedener Nutzer mit dem bekannten Erstpasswort zurück; Meldung im Journal). Ein Konto, das es schon vor havora gab, bekommt kein Erstpasswort, nur Attribute und Gruppen.
  - Stand je Nutzer in `/srv/hv/identity/lib/private/havora-users/<name>.json` (zuletzt übernommene Werte, ob havora das Konto angelegt hat, `pwdLastSet` danach). Die Liste mit den Erstpasswörtern rendert `apply` nach `/srv/hv/identity/users.json` (0600); ändert sie sich, startet Authelia neu und mit ihm der Abgleich. Das Journal (`havora logs identity-samba-accounts`) nennt nur Namen und Attribute, nie Passwörter. Ein fehlerhafter Nutzer (z. B. zu schwaches Passwort aus `secrets.yaml`) erscheint als `FEHLER` im Journal und hält weder die anderen noch den Start von Authelia auf.
  - **Erstzugangsdaten:** `havora-identity credentials <name>` (nur root) gibt Adresse der Anmeldung, Benutzername, Mail und Erstpasswort aus, dazu, ob der Passwortwechsel noch aussteht. Hat der Nutzer das Passwort inzwischen geändert (`pwdLastSet` weicht ab) oder bestand das Konto schon vor havora, gibt es kein Passwort aus (Exit-Code 1). `havora-identity user status` zeigt für alle Nutzerkonten, ob der Wechsel aussteht und ob das Erstpasswort noch gilt.
- **Erstpasswort und Passwortwechsel** (ab 0.14.0, wie im AD-Betrieb mit Clients üblich):
  1. Der Admin holt das Erstpasswort (`havora-identity credentials <name>`) und richtet damit im Profil des Nutzers dessen Geräte ein (Windows-Anmeldung, Thunderbird mit Geräte-Passwort, Authenticator-App).
  2. Danach: `havora-identity user must-change <name>` setzt „Benutzer muss Kennwort bei der nächsten Anmeldung ändern“ (`pwdLastSet=0`). `--undo` hebt das auf (`pwdLastSet=-1`, also jetzt). Admin-Konten bekommen eine Warnung (siehe unten), Dienstkonten und Konten mit „Kennwort läuft nie ab“ (dann erzwänge das AD nichts) weist der Befehl ab. Der Befehl führt den Stand des Erstpassworts mit (`pwdLastSet` im Stand je Nutzer), `credentials` gibt es also weiter aus, bis der Nutzer es ändert.
  3. **Mit Windows-Domänenrechner (Hauptweg):** Der Nutzer meldet sich mit dem Erstpasswort an, Windows verlangt sofort ein neues (wie bei jedem AD). Danach gilt das neue Passwort überall, auch an der Anmeldeseite.
  4. **Ohne Domänenrechner:** Authelia 4.39 kennt keinen Wechsel abgelaufener Passwörter. Das AD weist die Anmeldung mit dem alten Passwort ab (LDAP-Bind, Fehler 49/773 „must change password“), Authelia zeigt nur „Benutzername oder Passwort falsch“. Der Nutzer nimmt „Passwort vergessen?“: Authelia findet das Konto (`users_filter` schließt `pwdLastSet=0` ab 0.14.0 nicht mehr aus), schickt den Link, setzt das neue Passwort als `havora-authelia` (Recht „Kennwort zurücksetzen“), und das AD setzt `pwdLastSet` dabei auf jetzt: Der Zwang ist aufgehoben. Danach Anmeldung mit neuem Passwort und zweitem Faktor. Voraussetzung: Der Nutzer liest die Mail an seine Adresse aus dem AD, etwa in Thunderbird bzw. auf dem Handy mit Geräte-Passwort, das der Admin eingerichtet hat.
  5. **Admins:** Authelia darf Admin-Passwörter nicht zurücksetzen (Deny-ACE, `scripts/reset-acl`). Ein Admin mit ausstehendem Wechsel ändert sein Passwort am Windows-Domänenrechner, sonst setzt es ein anderer Admin (`samba-tool user setpassword`). Der Abgleich und `must-change` weisen darauf hin.
  - Laufende Sitzungen an der Anmeldeseite bleiben nach `must-change` bis zu ihrem Ablauf bestehen; Authelia prüft das Konto alle 5 Minuten (`refresh_interval`), sieht im Zwang zum Wechsel aber keinen Grund zum Abmelden.
  - Kundenanleitung: `freehold-docs/kunden/erstanmeldung.md`.
- **Authelia** (`havora-identity-authelia`): Nutzer und Gruppen aus dem AD per LDAPS (`ldaps://dc.<realm>`, Implementierung `activedirectory`, CA des DC), gebunden mit dem Dienstkonto `havora-authelia`. Anmelden können sich alle aktiven Nutzer außer den Dienstkonten (Vorgabe von Authelia für das AD plus Ausschluss der Gruppe `havora-service-accounts`).
  - **Passwort vergessen und ändern** (ab 0.12.0, Entscheidung Thorsten 2026-11-01): **Normale Nutzer** setzen ihr Passwort über „Passwort vergessen?“ zurück (Link per Mail, 15 Minuten gültig, einmal nutzbar) und ändern es angemeldet unter Einstellungen → Sicherheit (Einmal-Code per Mail, altes Passwort nötig). **Admin-Konten** (geschützte Gruppen) und **Dienstkonten** gehen so nicht; sie setzt ein Admin über SAMADCON bzw. `samba-tool user setpassword` zurück. Kundenanleitung: `freehold-docs/kunden/passwort-vergessen.md`.
    - **Recht im AD:** Authelia setzt das Passwort in beiden Fällen als `havora-authelia` (`unicodePwd` ersetzen; Ändern prüft vorher das alte Passwort per Bind). Dafür hat das Konto genau ein Schreibrecht, das erweiterte Recht **User-Force-Change-Password** („Kennwort zurücksetzen“): ein vererbbarer ACE an der Wurzel der Domäne, gültig nur für Objekte der Klasse `user` (`(OA;CIIO;CR;00299570-…;bf967aba-…;<SID>)`), damit auch Nutzer in eigenen OUs (SAMADCON) erfasst sind. `pwdLastSet` setzt das AD dabei selbst auf jetzt; `lockoutTime` braucht kein Recht, solange keine Kontosperre aktiv ist (Vorgabe der Provisionierung: Schwelle 0).
    - **Ausgenommen** per ausdrücklichem Deny-ACE am Konto (`(OD;;CR;00299570-…;;<SID>)`, geht dem geerbten Allow vor): alle Mitglieder der geschützten Gruppen, auch verschachtelt und als primäre Gruppe (Administrators, Domain/Enterprise/Schema Admins, Account/Server/Print/Backup Operators, Replicator, Domain Controllers, Read-only Domain Controllers, Key Admins, Enterprise Key Admins), dazu `Administrator`, `krbtgt` und alle Dienstkonten (`havora-service-accounts`, `havora-authelia`). **Samba kennt kein AdminSDHolder/SDProp**: Geschützte Konten erben den Allow-ACE wie alle anderen (im E2E geprüft), ohne Deny-ACE dürfte Authelia also auch Admins zurücksetzen. Dienstkonten findet Authelia ohnehin nicht (`users_filter`), es kommt keine Mail.
    - **Abgleich** (`scripts/reset-acl`): im Einmal-Container vor jedem Start von Authelia nach `scripts/users` (aus der Antwortdatei angelegte Admins sind also vor dem ersten Start ausgenommen; scheitert der Abgleich, startet Authelia nicht) und alle 5 Minuten per `havora-identity-reset-acl.timer` auf dem Host. Erst werden Deny-ACEs gesetzt, dann das Allow: Bricht ein Lauf ab, hat Authelia zu wenige Rechte, nie zu viele. Wer neu Admin wird, ist nach spätestens 5 Minuten ausgenommen (bis dahin bräuchte ein Angreifer zusätzlich sein Postfach); wer es nicht mehr ist, verliert den Deny-ACE beim nächsten Lauf. Protokoll: `journalctl -u havora-identity-reset-acl`, Probelauf `reset-acl --dry-run`.
    - **2FA bleibt Pflicht:** Zurücksetzen und Ändern lassen TOTP und WebAuthn unverändert; nach dem Zurücksetzen ist der Nutzer nicht angemeldet und braucht Passwort und zweiten Faktor.
    - **Mailadresse:** Authelia schickt Link und Codes an den ersten Wert von `mail`, dasselbe Attribut, das die Module per OIDC bekommen (`identityRetrieverFromStorage` nutzt `Emails[0]`). Ein eigenes Attribut nur für den Reset kennt Authelia 4.39 nicht; `users[].recovery_email` aus der Antwortdatei wird deshalb nicht ins AD geschrieben. Das Postfach liegt meist auf demselben Server, ist aber mit Geräte-Passwort (Thunderbird, Handy) auch bei vergessenem Kontopasswort erreichbar.
    - **Richtlinie** prüft das AD; Authelia meldet einen Verstoß als „entspricht nicht den Anforderungen“. Authelias eigene `password_policy` bleibt aus.
    - **Passwortrichtlinie** (ab 0.13.0, Entscheidung Thorsten 2026-11-01; `scripts/password-policy`): Komplexität an (drei von vier Zeichenklassen, nicht der Name), **Mindestlänge 12**, keine Historie, **kein Ablauf** (Höchstalter 0), **Mindestalter 0**, Kontosperre unverändert (aus). Gesetzt im Einmal-Container vor Konten und Nutzern, also gleich nach der Provisionierung und vor jedem Start von Authelia, und alle 5 Minuten mit `havora-identity-reset-acl`. Eine Änderung von Hand stellt der nächste Lauf zurück. Das Mindestalter 0 ist nötig: Authelia schickt beim Setzen das Control *Policy Hints* mit (nicht abschaltbar), damit prüft das AD auch beim Reset das Mindestalter, und mit 1 Tag ließe sich ein Erstpasswort am ersten Tag nicht zurücksetzen. Erstpasswörter aus `users` (32 Zeichen, Groß-, Kleinbuchstaben, Ziffern) erfüllen die Regeln; ein schwächeres aus `secrets.yaml` weist `scripts/users` mit `FEHLER` im Journal ab.
    - **Altes Passwort sofort ungültig:** `old password allowed period = 0` in `smb.conf` (Vorgabe von Samba: 60 min für NTLM und LDAP-Simple-Bind). Kerberos ist davon nicht betroffen. Auf Domänenrechnern heißt das nur: Sitzungen mit dem alten Passwort im Cache (z. B. per NTLM verbundene Laufwerke auf einem zweiten Rechner) fragen sofort neu nach, statt erst nach einer Stunde.
  - **Sprache und Marke** (ab 0.14.0): Eigene Mail-Vorlagen (`notifier.template_path`, `templates/authelia/mail/`) für alle drei Mailarten von Authelia 4.39: `IdentityVerificationOTC` (Einmal-Code für 2FA-Einrichtung und Passwort ändern), `IdentityVerificationJWT` (Link für „Passwort vergessen?“), `Event` (Hinweis: Passwort geändert bzw. zurückgesetzt, zweiter Faktor hinzugefügt bzw. entfernt), je als HTML und Text. Sprache aus `customer.locale` (havora-core, Standard `de_DE`): `de_*` deutsch, sonst englisch. Anrede „Sie“, Fußzeile mit dem Kundennamen und der Adresse der Anmeldung statt „Powered by Authelia“. HTML dezent in den Farben von Havora (Dämmerung, Gischt, Nacht; `freehold-brand/design/logo-richtlinie.md`) mit der Bildmarke als App-Icon (40 px, vom Server geladen: `https://sso.<domain>/static/media/logo.png`; Mailprogramme zeigen es oft erst nach Freigabe externer Bilder, ohne Bild bleibt nur der Kundenname). Die Wortmarke wird nicht als Text nachgesetzt (Logo-Richtlinie). **Dunkelmodus der Mailprogramme:** jede Fläche mit eigener Hintergrund-, jeder Text mit eigener Schriftfarbe (nie helle Schrift auf transparentem Grund), `color-scheme: light` für Programme, die das beachten; Programme, die trotzdem invertieren, kehren Grund und Schrift gemeinsam um. Das App-Icon hat seine eigene dunkle Kachel. Geprüft als Vorschau hell und invertiert (Firefox).
    - Die Vorlagen sind zweistufig: havora rendert sie mit Jinja2 (Sprache, Kundenname als Go-Zeichenkette), Authelia füllt sie als Go-Template. Titel und Details setzt Authelia englisch ein; die Vorlagen übersetzen die bekannten Titel und fallen sonst auf den englischen Titel zurück.
    - **Betreff:** Authelia setzt nur `{title}` ein, und das englisch. Deutsch deshalb fester Betreff `[<Kunde>] Ihr Benutzerkonto`, englisch `[<Kunde>] {title}`. Absendername bleibt `Anmeldung` (`smtp.name` in `module.yaml`, übersteuerbar mit `smtp.senders.identity`).
    - **Logo und Favicon der Anmeldeseite** (`server.asset_path`): App-Icon (128 px) und Favicon aus `freehold-brand` (`design/logo/png/app-icon`, `design/logo/favicon`), im Paket unter `module/assets/`, schreibgeschützt in den Container eingehängt. Authelia zeigt das Logo 64 px breit über dem Formular; das App-Icon passt auf hellen und dunklen Modus.
    - **Sprache der Anmeldeseite:** Authelia wählt sie im Browser (zuerst die Auswahl auf der Seite, im Local Storage gespeichert, dann die Browsersprache, sonst Englisch). Eine Standardsprache des Servers kennt Authelia 4.39 nicht.
  - **Hell- und Dunkelmodus** der Anmeldeseite nach Systemeinstellung (`theme: auto`, Authelia 4.39: `prefers-color-scheme`).
  - **2FA Pflicht** für alle (`default_policy: two_factor`), TOTP (SHA1, 6 Stellen, 30 s, wie die üblichen Apps) und WebAuthn. Die Einrichtung bestätigt ein Einmal-Code per Mail an die Adresse aus dem AD (`mail`); Nutzer ohne Mailadresse können keine 2FA einrichten.
  - **Gruppen:** wie die Vorgabe von Authelia für das AD (Sicherheits- und Verteilergruppen), seit 0.9.0 auch verschachtelt (`member:1.2.840.113556.1.4.1941:=`, LDAP_MATCHING_RULE_IN_CHAIN: Wer in einer Gruppe ist, die Mitglied von `havora-chat-users` ist, gilt als Mitglied von `havora-chat-users`, auch für `admin_groups`), dazu für jeden Nutzer `Domain Users`. Im AD ist das die primäre Gruppe (`primaryGroupID` 513) und steht deshalb nicht in `member`; ohne den Zusatz fehlte sie im Claim `groups` und in `Remote-Groups`. Module erkennen so „alle AD-Nutzer“, z. B. havora-cloud für die Rolle `user` von OpenCloud.
  - **admin.<domain>** nur für Mitglieder von `identity.authelia.admin_groups` (Standard `Domain Admins`), alle anderen bekommen 403.
  - **OIDC-Provider** für die Module: Jedes Modul meldet seine Clients in `module.yaml` an (`oidc_clients`, havora-core ≥ 0.8.0), `apply` erzeugt das Client-Secret (`oidc_<id>`) und trägt den Client ein: vertraulich, Authorization Code mit PKCE (S256, Pflicht), nur die genannten Redirect-URIs, 2FA. Das Secret steht als PBKDF2-Hash in der Konfiguration. Öffentliche Clients (`public: true` im Modulvertrag, havora-core ≥ 0.10.1; Browser-Apps, Desktop- und Mobil-Apps wie die von OpenCloud) stehen ohne Secret und mit `token_endpoint_auth_method: none` darin, ebenfalls nur mit PKCE. Zustimmung standardmäßig einmal je Anwendung, ein Jahr gemerkt (`consent`). Ohne Client bleibt der OIDC-Abschnitt leer.
  - **Zugang je Client nur für AD-Gruppen** (ab 0.9.0, `allowed_groups` im Modulvertrag, havora-core ≥ 0.13.0): eigene Autorisierungs-Policy `havora_<client>` mit `default_policy: deny` und 2FA nur für Mitglieder der Gruppen (auch verschachtelt). Andere Nutzer weist Authelia mit `access_denied` ab, ohne Zustimmungsseite; die Anwendung sieht sie nie. Beispiel: havora-chat, nur `havora-chat-users`.
  - **Zweiter Faktor nie vererbt** (ab 0.9.0): Authelia speichert TOTP- und WebAuthn-Geräte unter dem Nutzernamen. `scripts/mfa-guard` (`havora-identity-mfa-guard.timer`, alle 5 min, als root) merkt sich `whenCreated` je Konto; ist ein Konto gelöscht oder gleichnamig neu angelegt, löscht es TOTP und alle WebAuthn-Geräte des Namens (`authelia storage user … delete` im Container) und protokolliert das im Journal. Das neue Konto richtet den zweiten Faktor neu ein (Code per Mail). Fenster: bis zu 5 min nach dem Neuanlegen.
  - **Scope `havora_ad`** (ab 0.9.0): Claim `havora_ad_created` mit `whenCreated` des AD-Kontos (LDAP-Zusatzattribut, Claims-Policy `havora_ad`). Mit dem Nutzernamen bezeichnet er genau ein Konto; Authelias `sub` hängt dagegen am Nutzernamen und bekäme ein gelöschtes und gleichnamig neu angelegtes Konto wieder. `objectGUID` liefert Authelia 4.39 nicht brauchbar (binär; zusätzliche Attribute kennen nur Text, Zahl, Wahrheitswert).
  - **Forward-Auth** für havora-proxy: `/api/authz/forward-auth` (Remote-User, Remote-Groups, Remote-Email, Remote-Name).
  - **Mail** über `smtp()` von havora-core (≥ 0.13.2), Absender `Anmeldung <smtp.sender>` bzw. `smtp.senders.identity`: Ist havora-mail aktiv, sendet Authelia über das lokale Stalwart (Submission `mail.<domain>:4587` über 127.0.0.1, `AddHost` im Pod, Konto `havora-smtp-identity` mit App-Passwort, DKIM durch Stalwart); sonst direkt über den Abschnitt `smtp`. `none` heißt: TLS nicht Pflicht, STARTTLS wird genutzt, wenn das Relay es anbietet. Ohne beides schreibt Authelia Mails nach `/srv/hv/identity/authelia/notification.txt`; `havora validate` und `apply` melden dann eine WARNUNG, `havora status` zeigt sie unter der Tabelle, `--checkmk`/`--json` setzen „Konfiguration“ auf WARN. Ein nicht erreichbares Relay verhindert den Start nicht (`disable_startup_check`). Das frühere Feld `identity.authelia.smtp` gibt es nicht mehr (`validate` meldet einen Fehler).
  - **Speicher:** SQLite im eigenen Dataset (2FA-Geräte, Zustimmungen, Sperren), Sitzungen im Speicher (ein Neustart meldet alle ab). PostgreSQL später.
- **SAMADCON** (`havora-identity-samadcon`): Realm und DC aus der Antwortdatei (`SAMADCON_REALM`, `SAMADCON_DC_HOSTS=dc.<realm>`), keine freien Serveradressen, Anmeldung mit AD-Konto (Kerberos), LDAP mit Kerberos-Verschlüsselung bzw. LDAPS mit der CA des DC. Optionen wie upstream: alle Capabilities weg, `no-new-privileges`, tmpfs `/run/samadcon`, `/dev/shm` 64 MB; Volumes im Dataset `identity/samadcon` (`:U`, der Container läuft als UID 1000). Erreichbar nur über havora-proxy unter `admin.<domain>` (intern, Authelia davor). Abschaltbar mit `identity.samadcon.enabled: false`.
- **Domain und Realm fest:** Realm und NetBIOS-Name legt die Provisionierung in `sam.ldb` fest. Ändert die Antwortdatei danach `domain.primary`, `identity.realm` oder (über `customer.id`) `identity.netbios_domain`, weisen `havora validate` und `apply` das ab (`checks` in `module.yaml`, havora-core ≥ 0.9.0): „Die Domain kann nach der Einrichtung nicht geändert werden, der Server muss neu aufgesetzt werden.“ Die Prüfung `scripts/check-domain` liest den Realm aus der Datenbank selbst (Partition `DC=…` unter `lib/private/sam.ldb.d`), ersatzweise aus `lib/provision-smb.conf`, und die Domain aus `lib/havora-domain`, das die Provisionierung schreibt (fehlt bei Einrichtungen vor 0.6.0; dort fällt eine geänderte Domain über den abgeleiteten Realm auf). Bisher schrieb `apply` einen neuen Realm nur in `smb.conf`, und der DC lief nicht mehr.
- **CrowdSec:** Alle Container loggen ausdrücklich ins Journal (`LogDriver=journald`), Authelia mit der Kennung `authelia` (`LogOpt=tag=authelia`), die der Parser `LePresidente/authelia-logs` als Programm erwartet. Die Erfassung liest das Journal des Containers als `syslog`; die Nachricht ist das Textformat von Authelia (`key=value`, `remote_ip` = Client-Adresse aus `X-Forwarded-For` von Caddy). Szenarien `LePresidente/authelia-bf` (Fehlanmeldungen je Adresse) und `LePresidente/authelia-bf_user-enum` (viele Nutzernamen je Adresse).
- **Healthcheck:** Samba: LDAP und SMB-Port; Authelia: `/api/health`; SAMADCON: `/api/v1/health`. Pflichtregeln für Container erfüllt (`Notify=healthy`, `HealthOnFailure=kill`, Restart, Speichergrenzen: Samba 768M/1G, Authelia 192M/256M, SAMADCON 384M/512M).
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

Frischer `debian:trixie`-Container: shellcheck, Paketbau mit `dpkg-buildpackage`, lintian (Fehler und Warnungen brechen ab), Installation samt `Conflicts`, pytest mit Attrappen für `runuser` und `podman`. `tests/test_module.py` rendert Templates und Quadlets wie havora-core (Pflichtregeln, Namen, Ports, Authelia-Konfiguration je SMTP-Variante, OIDC-Clients, Schema, Routen).

Gegen das echte havora-core (lokal, die CI darf das private Repo nicht lesen): `tests/render.py <freehold-core> <ausgabe>` rendert mit erzeugten Secrets; danach `authelia validate-config` im Image und `quadlet -dryrun` auf trixie (Podman 5.4.2).

**E2E** (`tests/vm/run-e2e.sh`, als root auf dem Proxmox der Sandbox): frische VM aus der bashclub-OS-ISO, `sut-prepare.sh` aus freehold-vm (Pool, Tang, Test-Registry), Pakete havora-core/-host, havora-firewall und havora-identity, Antwortdatei `tests/vm/havora.yaml` mit Test-SMTP (`smtp-sink.py` auf der WireGuard-Adresse) und dem Test-Modul `tests/vm/oidctest` (ein OIDC-Client). Prüft mit `tests/vm/identity-e2e.py`:
- `apply`, `apply -n` leer, Samba, Authelia und SAMADCON healthy (`havora status --json`), Checkmk grün, Authelia und SAMADCON nur auf `127.0.0.1`.
- Dienstkonto `havora-authelia` (nur Domain Users, Passwort läuft nicht ab), AD-Nutzer mit Mailadresse.
- Erste Anmeldung über die API von Authelia: Passwort, Einmal-Code per Mail (Test-SMTP), TOTP einrichten (RFC 6238 in Python, wie `oathtool --totp -b`), Anmeldung mit TOTP.
- Forward-Auth: ohne Anmeldung 302 zum Portal, nur Passwort 302 (2FA Pflicht), Admin mit 2FA 200 mit `Remote-Groups`, Nicht-Admin an `admin.<domain>` 403.
- OIDC: ohne PKCE abgewiesen (`invalid_request`), Zustimmung einmal, Code-Flow mit PKCE (S256), Token ohne `code_verifier` abgewiesen, `id_token` (iss, aud, nonce), userinfo mit Gruppen.
- SAMADCON: Anmeldeseite, Anmeldung mit AD-Konto über die API (Kerberos), falsches Passwort abgewiesen.
- Ohne Relay: WARNUNG in `validate`, `status` und Checkmk, Code landet in `notification.txt` (deutsche Vorlage); Relay zurück, alles grün.
- SAMADCON ab- und wieder anschalten (Pod-Neustart), Neustart des Servers: alles healthy, Anmeldung mit dem gespeicherten TOTP, OIDC und SAMADCON wieder.

Integrationstest von Hand auf dem Spike-DC (rootless, Samba 4.22, 2026-10-22) ✅: Installation verdrängt `python3-samba` und `samba-common-bin` (sonst nichts, `smbclient` bleibt); `samba-tool domain level show`, `testparm`, `smbstatus`, `ldbsearch -H /var/lib/samba/private/sam.ldb`, `samba-tool ntacl get <Host-Pfad>`, `wbinfo -p`, `net ads info`, `pdbedit -L`, Passwort per Pipe, Schleife mit `</dev/null`, Abweisung als Nicht-root, `man samba-tool`. Automatisiert folgt er als Szenario S10 in `freehold-vm`.

## Lizenz

AGPL-3.0-or-later
