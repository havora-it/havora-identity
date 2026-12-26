"""Modul identity: Templates und Quadlets rendern und prüfen.

Rendert wie havora-core (Jinja2, StrictUndefined, gleiche Globals und
Filter), aber ohne dessen Paket: Die CI darf das private freehold-core nicht
lesen. Gegen das echte havora-core rendert tests/render.py (lokal, mit
authelia validate-config und quadlet -dryrun).
"""
import copy
import ipaddress
import json
import os
import re
import subprocess
from pathlib import Path

import jinja2
import jsonschema
import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
MODULE = ROOT / "module"
META = yaml.safe_load((MODULE / "module.yaml").read_text())
SCHEMA = json.loads((MODULE / "schema.json").read_text())
FACTS = {"service_ip": "10.91.0.210", "wireguard_ip": "10.77.0.1"}
CONFIG = {
    "customer": {"id": "muster", "name": "Muster & Söhne", "timezone": "Europe/Berlin"},
    "domain": {"primary": "muster.de", "hostnames": {}},
    "identity": {
        "realm": "ad.muster.de", "netbios_domain": "MUSTER", "certificates": "letsencrypt",
        "functional_level": "2016",
        "authelia": {"admin_groups": ["Domain Admins"], "consent": "pre-configured", "log_level": "info"},
        "samadcon": {"enabled": True, "language": "de"},
        "invite": {"enabled": True, "valid": "7d"},
    },
    "smtp": {"host": "smtp.example.net", "encryption": "starttls", "username": "sso@muster.de",
             "password": "secret:smtp_password", "sender": "Kanzlei <sso@muster.de>"},
}
CLIENTS = [{"id": "bulwark", "name": "Webmail", "module": "mail", "secret": "oidc_bulwark",
            "redirect_uris": ["https://mail.muster.de/oauth/callback"], "scopes": ["openid", "profile", "email"],
            "token_endpoint_auth_method": "client_secret_basic"}]
RULES = ("Notify=healthy", "HealthOnFailure=kill", "Restart=on-failure", "RestartSec=", "MemoryHigh=", "MemoryMax=")


ACCOUNTS = [{"name": "mail", "module": "mail", "user": "havora-ldap-mail", "secret": "ldap_mail",
             "dn": "CN=havora-ldap-mail,OU=Havora-System,DC=ad,DC=muster,DC=de"},
            {"name": "cloud", "module": "cloud", "user": "havora-ldap-cloud", "secret": "ldap_cloud",
             "dn": "CN=havora-ldap-cloud,OU=Havora-System,DC=ad,DC=muster,DC=de"}]


def split_sender(text):
    """Wie havora.render.split_sender (havora-core 0.10.3)."""
    match = re.fullmatch(r'\s*"?(.*?)"?\s*<([^<>]+)>\s*', text)
    return (match.group(1).strip(), match.group(2).strip()) if match else ("", text.strip())


def smtp_helper(config, module):
    """Nachbau von smtp() aus havora-core 0.13.2 (Renderer._smtp). havora-mail
    gilt als aktiv, wenn config den Abschnitt mail hat: Dann sendet das Modul
    über Stalwart (Konto havora-smtp-<modul>), sonst direkt über smtp."""
    def smtp(name=None):
        primary = config["domain"]["primary"]
        name = name or (META.get("smtp") or {}).get("name")
        shared = config.get("smtp") or {}
        local = "mail" in config and module != "mail"
        if not shared and not local:
            return None
        if module in shared.get("senders", {}):
            sender_name, address = split_sender(shared["senders"][module])
        else:
            sender_name, address = split_sender(shared.get("sender") or f"noreply@{primary}")
            sender_name = name or sender_name
        common = {"sender": f"{sender_name} <{address}>" if sender_name else address,
                  "sender_name": sender_name, "sender_address": address}
        if local:
            return {"source": "mail", "local": True, "host": f"mail.{primary}", "port": 4587,
                    "encryption": "starttls", "username": f"havora-smtp-{module}@{primary}",
                    "password": f"geheim-smtp_{module}", **common}
        encryption = shared.get("encryption", "starttls")
        password = shared.get("password")
        return {"source": "smtp", "local": False, "host": shared["host"],
                "port": shared.get("port") or {"starttls": 587, "tls": 465, "none": 25}[encryption],
                "encryption": encryption, "username": shared.get("username"),
                "password": f"geheim-{password[7:]}" if password else None, **common}
    return smtp


# Reservierte Namen wie havora-core 0.26.0 (havora.render.ldap_user_filter,
# reserved, reserved_accounts)
RESERVED = {"prefixes": ["havora-"], "names": ["havora"], "ou": "Havora-System"}
RESERVED_ACCOUNTS = [{"name": "havora-admin", "module": "mail", "kind": "lokal"},
                     {"name": "havora-smtp-identity", "module": "identity", "kind": "smtp"}]


def ldap_user_filter(allow=(), service=True):
    """Wie Renderer._ldap_user_filter (havora-core 0.26.0), Realm aus CONFIG."""
    parts = []
    for v in RESERVED["prefixes"]:
        parts += [f"(sAMAccountName={v}*)", f"(userPrincipalName={v}*)", f"(mail={v}*)", f"(proxyAddresses=smtp:{v}*)"]
    for v in RESERVED["names"]:
        parts += [f"(sAMAccountName={v})", f"(userPrincipalName={v}@*)", f"(mail={v}@*)",
                  f"(proxyAddresses=smtp:{v}@*)"]
    clause = "(!(|" + "".join(parts) + "))"
    base_dn = "DC=" + ",DC=".join(CONFIG["identity"]["realm"].lower().split("."))
    exempt = [f"(memberOf=CN=havora-service-accounts,CN=Users,{base_dn})"] if service else []
    exempt += [f"(sAMAccountName={a})" for a in allow]
    return "(|" + "".join(exempt) + clause + ")" if exempt else clause


def env(directory, config, clients, accounts=ACCOUNTS):
    def hostname(name):
        return f"{config['domain']['hostnames'].get(name, name)}.{config['domain']['primary']}"

    e = jinja2.Environment(loader=jinja2.FileSystemLoader(str(directory)), undefined=jinja2.StrictUndefined,
                           keep_trailing_newline=True, autoescape=False)
    e.filters["ip"] = lambda v: str(ipaddress.ip_interface(v).ip)
    e.filters["network"] = lambda v: str(ipaddress.ip_interface(v).network)
    e.filters["pbkdf2_sha512"] = lambda v: f"$pbkdf2-sha512$310000$salz${v}"
    e.globals.update(config=config, facts=FACTS, module=META, home="/srv/hv/identity", hostname=hostname,
                     secret=lambda name: f"geheim-{name}", oidc_clients=clients, ldap_accounts=accounts,
                     smtp=smtp_helper(config, "identity"), smtp_local=lambda: "mail" in config,
                     reserved=RESERVED, reserved_accounts=RESERVED_ACCOUNTS, ldap_user_filter=ldap_user_filter,
                     valkey=lambda: {"user": "identity", "password": "geheim-valkey_identity",
                                     "prefix": "authelia-session:", "socket": "/run/havora-valkey/valkey.sock",
                                     "socket_dir": "/run/havora-valkey", "group": "hv-valkey-clients"},
                     # visibility() aus havora-core 0.109.0 (ADR 0042): _public nennt öffentliche Namen
                     visibility=lambda label: "public" if label in config.get("_public", ()) else "internal")
    # Verzeichnis aus havora-core 0.165.0 (ADR 0052, havora.directory aus
    # HAVORA_CORE_SRC): Baum aus _directory_layout, Gruppen aus _directory_groups
    from havora import directory as core_dir
    realm = config["identity"]["realm"]
    layout = config.get("_directory_layout", "legacy")
    e.globals.update(directory_layout=layout,
                     directory_ou=lambda role, layout_=None: core_dir.directory_ou(role, realm, layout_ or layout),
                     directory_ous=lambda layout_=None: core_dir.directory_ous(realm, layout_ or layout),
                     directory_tree=lambda: core_dir.tree(realm),
                     service_group_dn=lambda layout_=None: core_dir.service_group_dn(realm, layout_ or layout),
                     directory_groups=config.get("_directory_groups", []),
                     directory_refresh=config.get("_directory_refresh", []))
    return e


def render(name, config=None, clients=CLIENTS, quadlet=False, accounts=ACCOUNTS, active=None):
    config = config or CONFIG
    directory = MODULE / ("quadlet" if quadlet else "templates")
    e = env(directory, config, clients, accounts)
    # Wie havora-core: module_active nur mit bekannten aktiven Modulen
    e.globals["module_active"] = lambda name: name in (active if active is not None else {"identity", "proxy"})
    return e.get_template(name).render()


def condition(text, config):
    return bool(env(MODULE, config, []).compile_expression(text)())


def setting(content, key):
    values = re.findall(rf"^{key}=(.*)$", content, re.MULTILINE)
    return values[-1] if values else None


def authelia(config=None, clients=CLIENTS):
    return yaml.safe_load(render("authelia/configuration.yml.j2", config, clients))


def with_smtp(**smtp):
    config = copy.deepcopy(CONFIG)
    if smtp.get("remove"):
        del config["smtp"]
    else:
        config["smtp"].update(smtp)
    return config


def test_files_exist():
    for entry in META["files"]:
        assert (MODULE / "templates" / entry["template"]).is_file()
    for entry in META["quadlets"]:
        assert (MODULE / "quadlet" / entry["file"]).is_file()
    assert {p.name for p in (MODULE / "quadlet").iterdir()} == {e["file"] for e in META["quadlets"]}


@pytest.mark.parametrize("entry", META["quadlets"], ids=lambda e: e["file"])
def test_quadlet_rules_and_names(entry):
    name = entry["file"]
    content = render(name, quadlet=True)
    stem, ext = name.rsplit(".", 1)
    assert stem.startswith("havora-identity")
    key = {"container": "ContainerName", "pod": "PodName"}[ext]
    assert setting(content, key) == stem
    if ext == "container" and "Type=oneshot" not in content:
        for rule in RULES:
            assert rule in content, f"{name}: {rule} fehlt"
        assert setting(content, "Pod") == "havora-identity.pod"
        assert re.search(r"^Image=registry\.havora-it\.de/havora-identity/[a-z]+:\d+\.\d+$", content, re.MULTILINE)
    # PublishPort nur auf 127.0.0.1 bzw. internen Adressen (CI-Lint in freehold-ci)
    for value in re.findall(r"^PublishPort=(.*)$", content, re.MULTILINE):
        assert value.split(":")[0] in ("127.0.0.1", FACTS["service_ip"]), value
    # Ausgabe ausdrücklich ins Journal (CrowdSec, havora logs)
    if ext == "container":
        assert setting(content, "LogDriver") == "journald"


def test_pod_ports():
    pod = render("havora-identity.pod", quadlet=True)
    ports = re.findall(r"^PublishPort=(.*)$", pod, re.MULTILINE)
    assert "127.0.0.1:9443:8443/tcp" in ports
    # Authelia und Willkommensseite nur über Unix-Sockets (ab 0.40.0)
    assert not any(p.endswith((":9091/tcp", ":9092/tcp")) for p in ports)
    assert "10.91.0.210:10389:389/tcp" in ports and "10.91.0.210:10636:636/tcp" in ports
    # Nur 127.0.0.1 und die Dienst-Adresse; wg0 und weitere Netzwerkkarten per DNAT
    assert {p.split(":")[0] for p in ports} == {"127.0.0.1", "10.91.0.210"}
    assert "127.0.0.1:10445:445/tcp" in ports and "10.91.0.210:50000-50100:50000-50100/tcp" in ports
    assert setting(pod, "Network") == "pasta:-a,10.91.0.210,--map-host-loopback,169.254.1.3"
    assert setting(pod, "DNS") == "127.0.0.1"
    # Pod bleibt, wenn Samba mit Authelia neu startet (ohne SAMADCON und
    # Einladung sonst leer, Quadlet: stop)
    assert re.findall(r"^PodmanArgs=(.*)$", pod, re.MULTILINE) == ["--share=net --exit-policy=continue"]
    off = copy.deepcopy(CONFIG)
    off["identity"]["samadcon"]["enabled"] = False
    assert "8443" not in render("havora-identity.pod", off, quadlet=True)
    entry = next(e for e in META["quadlets"] if e["file"] == "havora-identity-samadcon.container")
    assert condition(entry["when"], CONFIG) and not condition(entry["when"], off)


def test_samba_in_pod_keeps_hostname():
    samba = render("havora-identity-samba.container", quadlet=True)
    assert setting(samba, "HostName") == "dc" and setting(samba, "Network") is None
    assert "PublishPort" not in samba


def test_samadcon_settings():
    content = render("havora-identity-samadcon.container", quadlet=True)
    env_lines = dict(v.split("=", 1) for v in re.findall(r"^Environment=(.*)$", content, re.MULTILINE))
    assert env_lines["SAMADCON_REALM"] == "AD.MUSTER.DE"
    assert env_lines["SAMADCON_DC_HOSTS"] == "dc.ad.muster.de"
    assert env_lines["SAMADCON_PUBLIC_HOST"] == "admin.muster.de"
    assert env_lines["SAMADCON_ALLOW_CUSTOM_SERVERS"] == "0"
    assert setting(content, "ShmSize") == "64m"
    assert "destination=/run/samadcon" in setting(content, "Mount")
    for target in ("/etc/samadcon/tls", "/var/cache/samadcon", "/var/lib/samadcon", "/var/log/samadcon"):
        assert re.search(rf"^Volume=%h/samadcon/\w+:{target}:U$", content, re.MULTILINE)
    # Ab SAMADCON 0.6.26: Benutzer von Authelia aus Remote-User, nur vom Proxy
    # (über pasta mit der Dienst-Adresse als Absender), Anmeldung am Proxy
    # vorbei abgewiesen
    assert env_lines["SAMADCON_TRUSTED_PROXIES"] == FACTS["service_ip"]
    assert env_lines["SAMADCON_PROXY_USER_HEADER"] == "Remote-User"
    assert env_lines["SAMADCON_PROXY_USER_REQUIRED"] == "1"


def test_samadcon_require_sso_off():
    """Notfallweg: identity.samadcon.require_sso: false lässt die Anmeldung ohne Authelia zu."""
    config = copy.deepcopy(CONFIG)
    config["identity"]["samadcon"]["require_sso"] = False
    content = render("havora-identity-samadcon.container", config, quadlet=True)
    env_lines = dict(v.split("=", 1) for v in re.findall(r"^Environment=(.*)$", content, re.MULTILINE))
    assert env_lines["SAMADCON_PROXY_USER_REQUIRED"] == "0"
    assert env_lines["SAMADCON_PROXY_USER_HEADER"] == "Remote-User"
    assert SCHEMA["properties"]["identity"]["properties"]["samadcon"]["properties"]["require_sso"]["default"] is True


def test_authelia_config():
    c = authelia()
    ldap = c["authentication_backend"]["ldap"]
    assert ldap["implementation"] == "activedirectory"
    assert ldap["address"] == "ldaps://dc.ad.muster.de:636"
    assert ldap["base_dn"] == "DC=ad,DC=muster,DC=de"
    assert ldap["user"] == "CN=havora-authelia,OU=Havora-System,DC=ad,DC=muster,DC=de"
    assert ldap["password"] == "geheim-authelia_ldap"
    assert c["authentication_backend"]["password_reset"]["disable"] is False
    assert c["access_control"]["default_policy"] == "two_factor"
    assert c["access_control"]["rules"][0] == {"domain": "admin.muster.de", "policy": "two_factor",
                                                "subject": ["group:Domain Admins"]}
    assert c["access_control"]["rules"][1] == {"domain": "admin.muster.de", "policy": "deny"}
    assert c["session"]["cookies"] == [{"domain": "muster.de", "authelia_url": "https://sso.muster.de"}]
    assert c["storage"]["local"]["path"] == "/config/db.sqlite3"
    assert c["webauthn"]["disable"] is False and c["webauthn"]["display_name"] == "Muster & Söhne"
    assert c["server"]["endpoints"]["authz"]["forward-auth"]["implementation"] == "ForwardAuth"


def test_authelia_session_defaults_and_override():
    """Sitzungswerte ab 0.45.0: 1h Inaktivität, 1h Ablauf, „Angemeldet bleiben“ aus; übersteuerbar."""
    c = authelia()
    assert (c["session"]["inactivity"], c["session"]["expiration"], c["session"]["remember_me"]) == ("1h", "1h", -1)
    props = SCHEMA["properties"]["identity"]["properties"]["authelia"]["properties"]["session"]["properties"]
    assert {k: v["default"] for k, v in props.items()} == {"inactivity": "1h", "expiration": "1h", "remember_me": "off"}
    # Wer einen Wert gesetzt hat, behält ihn
    config = copy.deepcopy(CONFIG)
    config["identity"]["authelia"]["session"] = {"inactivity": "5m", "remember_me": "30d"}
    c = authelia(config)
    assert (c["session"]["inactivity"], c["session"]["expiration"], c["session"]["remember_me"]) == ("5m", "1h", "30d")
    import jsonschema
    sub = SCHEMA["properties"]["identity"]["properties"]["authelia"]["properties"]["session"]
    for bad in ({"inactivity": "0m"}, {"inactivity": "5"}, {"remember_me": "-1"}, {"idle": "5m"}):
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(bad, sub)


def test_authelia_sessions_in_valkey():
    """Sitzungen im gemeinsamen Valkey über dessen Unix-Socket (ADR 0037), eigener ACL-Nutzer mit Passwort."""
    redis = authelia()["session"]["redis"]
    assert redis == {"host": "/run/havora-valkey/valkey.sock", "username": "identity",
                     "password": "geheim-valkey_identity"}
    assert "port" not in redis  # Port 0: Authelia nimmt einen absoluten Pfad als Unix-Socket
    assert "valkey" in META["requires"] and META["valkey"] == {"prefix": "authelia-session:"}
    assert "hv-valkey-clients" in META["groups"]
    unit = render("havora-identity-authelia.container", quadlet=True)
    assert "Volume=/run/havora-valkey:/run/havora-valkey:ro" in unit
    assert "PodmanArgs=--group-add=keep-groups" in unit


def test_oidc_lifespans_per_client():
    """oidc_clients[].lifespans (havora-core >= 0.121.0): eigene Laufzeiten je Client, sonst Vorgaben."""
    clients = [dict(CLIENTS[0], id="opencloud-desktop", lifespans={"refresh_token": "90d"}),
               dict(CLIENTS[0], id="opencloud-web", lifespans=None)]
    c = authelia(clients=clients)
    oidc = c["identity_providers"]["oidc"]
    assert oidc["lifespans"] == {"custom": {"havora_opencloud_desktop": {"refresh_token": "90d"}}}
    by_id = {x["client_id"]: x for x in oidc["clients"]}
    assert by_id["opencloud-desktop"]["lifespan"] == "havora_opencloud_desktop"
    assert "lifespan" not in by_id["opencloud-web"]
    assert "lifespans" not in authelia()["identity_providers"]["oidc"]


def test_password_reset_and_change():
    """Passwort vergessen (Link per Mail) und ändern für normale Nutzer (Entscheidung 2026-11-01)."""
    c = authelia()
    assert c["authentication_backend"]["password_reset"] == {"disable": False}
    assert c["authentication_backend"]["password_change"] == {"disable": False}
    assert "custom_url" not in c["authentication_backend"]["password_reset"]
    assert c["identity_validation"]["reset_password"] == {"jwt_lifespan": "15m", "jwt_secret": "geheim-authelia_jwt"}
    # Mails gehen an die Adresse aus dem AD, Pflicht zur 2FA bleibt
    assert c["access_control"]["default_policy"] == "two_factor"
    assert "!(memberOf=CN=havora-service-accounts" in c["authentication_backend"]["ldap"]["users_filter"]


def test_reset_acl_runs_before_authelia():
    """scripts/reset-acl läuft im Einmal-Container vor Authelia und als Timer auf dem Host."""
    quadlet = render("havora-identity-samba-accounts.container", quadlet=True)
    assert ("Volume=/usr/share/havora/modules/identity/scripts/reset-acl:/usr/local/sbin/havora-reset-acl:ro"
            in quadlet.splitlines())
    accounts = (MODULE / "scripts" / "accounts").read_text()
    assert accounts.index("havora-users") < accounts.index("python3 /usr/local/sbin/havora-reset-acl")
    assert "havora-identity-reset-acl.timer" in META["enable"]
    debian = MODULE.parent / "debian"
    service = (debian / "havora-identity.havora-identity-reset-acl.service").read_text()
    assert "ExecStart=/usr/share/havora/modules/identity/scripts/reset-acl" in service
    assert "Unit=havora-identity-reset-acl.service" in (debian / "havora-identity.havora-identity-reset-acl.timer").read_text()
    assert "--name=havora-identity-reset-acl --no-enable" in (debian / "rules").read_text()


def test_password_policy_and_old_password():
    """Richtlinie vor Konten und Nutzern und alle 5 min; altes Passwort sofort ungültig (Thorsten 2026-11-01)."""
    accounts = (MODULE / "scripts" / "accounts").read_text()
    assert accounts.index("havora-password-policy") < accounts.index("account havora-authelia")
    quadlet = render("havora-identity-samba-accounts.container", quadlet=True)
    assert ("Volume=/usr/share/havora/modules/identity/scripts/password-policy:/usr/local/sbin/havora-password-policy:ro"
            in quadlet.splitlines())
    service = (MODULE.parent / "debian" / "havora-identity.havora-identity-reset-acl.service").read_text()
    assert "ExecStart=/usr/share/havora/modules/identity/scripts/password-policy" in service
    assert re.search(r"^\s*old password allowed period = 0$", render("smb.conf.j2"), re.MULTILINE)


def test_password_policy_script(tmp_path):
    """Setzt nur Abweichungen; zweiter Lauf ändert nichts."""
    import os
    import subprocess
    show = tmp_path / "show"
    show.write_text("Password complexity: on\nPassword history length: 24\nMinimum password length: 7\n"
                    "Minimum password age (days): 1\nMaximum password age (days): 42\n"
                    "Account lockout threshold (attempts): 0\n")
    log = tmp_path / "log"
    tool = tmp_path / "samba-tool"
    tool.write_text(f"#!/bin/sh\nif [ \"$3\" = show ]; then cat {show}; else echo \"$@\" >>{log}; fi\n")
    tool.chmod(0o755)
    env = dict(os.environ, PATH=f"{tmp_path}:{os.environ['PATH']}")
    script = str(MODULE / "scripts" / "password-policy")
    out = subprocess.run(["sh", script], env=env, capture_output=True, text=True, check=True).stdout
    assert out.strip() == ("Passwortrichtlinie gesetzt: --history-length=0 --max-pwd-age=0 --min-pwd-age=0 "
                           "--min-pwd-length=12")
    assert "lockout" not in log.read_text()
    show.write_text("Password complexity: on\nPassword history length: 0\nMinimum password length: 12\n"
                    "Minimum password age (days): 0\nMaximum password age (days): 0\n")
    log.unlink()
    out = subprocess.run(["sh", script], env=env, capture_output=True, text=True, check=True).stdout
    assert out.strip() == "Passwortrichtlinie aktuell" and not log.exists()


def test_authelia_hostnames_override():
    config = copy.deepcopy(CONFIG)
    config["domain"]["hostnames"] = {"sso": "login", "admin": "verwaltung"}
    c = authelia(config)
    assert c["session"]["cookies"][0]["authelia_url"] == "https://login.muster.de"
    assert c["access_control"]["rules"][0]["domain"] == "verwaltung.muster.de"


@pytest.mark.parametrize("encryption, address", [("starttls", "submission://smtp.example.net:587"),
                                                 ("tls", "submissions://smtp.example.net:465"),
                                                 ("none", "smtp://smtp.example.net:25")])
def test_smtp(encryption, address):
    smtp = authelia(with_smtp(encryption=encryption))["notifier"]["smtp"]
    assert smtp["address"] == address
    assert smtp["password"] == "geheim-smtp_password"
    assert smtp["sender"] == "Anmeldung <sso@muster.de>"
    # Deutsch (Standard customer.locale de_DE): fester Betreff, Authelia setzt {title} englisch ein
    assert smtp["subject"] == "[Muster & Söhne] Ihr Benutzerkonto"
    assert ("tls" in smtp) == (encryption != "none")
    assert smtp.get("disable_require_tls", False) == (encryption == "none")
    # Virenscan beim Neuladen von clamd blockiert bis ~40 s (Standard wäre 5 s)
    assert smtp["timeout"] == "60s"


def test_smtp_port_and_without_login():
    config = with_smtp(port=2525)
    del config["smtp"]["username"]
    del config["smtp"]["password"]
    smtp = authelia(config)["notifier"]["smtp"]
    assert smtp["address"] == "submission://smtp.example.net:2525"
    assert "username" not in smtp and "password" not in smtp


def notice(path):
    (entry,) = [n for n in META["notices"] if n["path"] == path]
    return entry


def test_without_relay_filesystem_and_notice():
    config = with_smtp(remove=True)
    notifier = authelia(config)["notifier"]
    assert notifier["filesystem"] == {"filename": "/config/notification.txt"} and "smtp" not in notifier
    warn, info = [n for n in META["notices"] if n["path"] == "smtp"]
    assert warn.get("level", "warning") == "warning" and info["level"] == "info"
    assert condition(warn["when"], config) and not condition(warn["when"], CONFIG)
    assert not condition(warn["when"], dict(config, smtp={"host": "relay"}))
    assert "havora smtp off" in warn["message"] and "havora identity code" in warn["message"]
    # ausdrücklich ohne Mail (smtp: false): nur HINWEIS
    declined = dict(config, smtp=False)
    assert condition(info["when"], declined) and not condition(warn["when"], declined)
    assert not condition(info["when"], config)
    # Mail aus: kein „Passwort vergessen“
    assert authelia(config)["authentication_backend"]["password_reset"] == {"disable": True}


SHARED = {"host": "relay.example.net", "encryption": "tls", "username": "havora",
          "password": "secret:relay_password", "sender": "Kanzlei <noreply@muster.de>"}


def test_shared_smtp():
    """Gemeinsamer Abschnitt smtp (havora-core 0.10.3): Name des Moduls vor der Adresse aus sender."""
    config = dict(with_smtp(remove=True), smtp=SHARED)
    smtp = authelia(config)["notifier"]["smtp"]
    assert smtp["address"] == "submissions://relay.example.net:465"
    assert smtp["username"] == "havora" and smtp["password"] == "geheim-relay_password"
    assert smtp["sender"] == "Anmeldung <noreply@muster.de>"
    assert smtp["tls"]["server_name"] == "relay.example.net"
    config["smtp"] = dict(SHARED, senders={"identity": "Login <sso@muster.de>"})
    assert authelia(config)["notifier"]["smtp"]["sender"] == "Login <sso@muster.de>"
    # ohne Absender: noreply@<domain>
    config["smtp"] = {"host": "relay.example.net"}
    smtp = authelia(config)["notifier"]["smtp"]
    assert smtp["sender"] == "Anmeldung <noreply@muster.de>" and "username" not in smtp


def test_smtp_via_stalwart():
    """Mit havora-mail: Submission von Stalwart über 127.0.0.1 (AddHost im Pod), eigenes Konto."""
    config = dict(CONFIG, mail={})
    smtp = authelia(config)["notifier"]["smtp"]
    assert smtp["address"] == "submission://mail.muster.de:4587"
    assert smtp["username"] == "havora-smtp-identity@muster.de" and smtp["password"] == "geheim-smtp_identity"
    assert smtp["sender"] == "Anmeldung <sso@muster.de>" and smtp["tls"]["server_name"] == "mail.muster.de"
    pod = render("havora-identity.pod", config, quadlet=True)
    assert "AddHost=mail.muster.de:169.254.1.3" in pod and "--map-host-loopback,169.254.1.3" in pod
    assert "AddHost" not in render("havora-identity.pod", CONFIG, quadlet=True)
    container = render("havora-identity-authelia.container", config, quadlet=True)
    assert "Volume=/etc/ssl/certs/ca-certificates.crt:/etc/havora/certs/host-ca.pem:ro" in container
    assert "host-ca.pem" not in render("havora-identity-authelia.container", CONFIG, quadlet=True)
    # auch ohne Abschnitt smtp (Stalwart stellt direkt zu), kein Hinweis
    config = dict(with_smtp(remove=True), mail={})
    assert authelia(config)["notifier"]["smtp"]["sender"] == "Anmeldung <noreply@muster.de>"
    assert not any(condition(n["when"], config) for n in META["notices"] if n["path"] == "smtp")


def test_oidc_clients():
    oidc = authelia()["identity_providers"]["oidc"]
    assert oidc["enforce_pkce"] == "always"
    assert oidc["jwks"][0]["key"] == "geheim-authelia_oidc_jwk\n"
    (client,) = oidc["clients"]
    assert client["client_id"] == "bulwark" and client["public"] is False
    assert client["client_secret"] == "$pbkdf2-sha512$310000$salz$geheim-oidc_bulwark"
    assert client["redirect_uris"] == ["https://mail.muster.de/oauth/callback"]
    assert client["require_pkce"] is True and client["pkce_challenge_method"] == "S256"
    assert client["authorization_policy"] == "two_factor"
    assert client["grant_types"] == ["authorization_code"] and client["response_types"] == ["code"]
    assert client["consent_mode"] == "pre-configured"


def test_client_without_pkce():
    """require_pkce: false (havora-core) nur für diesen Client; global dann public_clients_only."""
    tasks = dict(CLIENTS[0], id="tasks", module="tasks", secret="oidc_tasks", require_pkce=False,
                 redirect_uris=["https://tasks.muster.de/auth/openid/havora"])
    oidc = authelia(clients=CLIENTS + [tasks])["identity_providers"]["oidc"]
    assert oidc["enforce_pkce"] == "public_clients_only"
    bulwark, tasks = oidc["clients"]
    assert bulwark["require_pkce"] is True and bulwark["pkce_challenge_method"] == "S256"
    assert tasks["require_pkce"] is False and "pkce_challenge_method" not in tasks
    assert tasks["client_secret"] and tasks["public"] is False
    # Ausdrücklich true wie ohne Angabe
    oidc = authelia(clients=[dict(CLIENTS[0], require_pkce=True)])["identity_providers"]["oidc"]
    assert oidc["enforce_pkce"] == "always" and oidc["clients"][0]["require_pkce"] is True


def test_public_client_without_secret():
    web = {"id": "opencloud-web", "name": "Dateiablage", "module": "cloud", "secret": None, "public": True,
           "redirect_uris": ["https://cloud.muster.de/oidc-callback.html"],
           "scopes": ["openid", "profile", "email", "groups", "offline_access"], "token_endpoint_auth_method": "none"}
    app = dict(web, id="opencloud-desktop", redirect_uris=["http://127.0.0.1", "http://localhost"])
    clients = authelia(clients=CLIENTS + [web, app])["identity_providers"]["oidc"]["clients"]
    assert [c["client_id"] for c in clients] == ["bulwark", "opencloud-web", "opencloud-desktop"]
    for c in clients[1:]:
        assert c["public"] is True and "client_secret" not in c
        assert c["token_endpoint_auth_method"] == "none" and c["require_pkce"] is True
        assert c["grant_types"] == ["authorization_code", "refresh_token"]
    assert clients[2]["redirect_uris"] == ["http://127.0.0.1", "http://localhost"]
    # havora-core vor 0.12.0 liefert kein public
    assert clients[0]["public"] is False


def test_users_filter_without_service_accounts():
    """Dienstkonten (havora-authelia, havora-ldap-*) melden sich nie an Authelia an."""
    f = authelia()["authentication_backend"]["ldap"]["users_filter"]
    assert f.startswith("(&(|({username_attribute}={input})({mail_attribute}={input}))(sAMAccountType=805306368)")
    assert f.endswith("(!(memberOf=CN=havora-service-accounts,CN=Users,DC=ad,DC=muster,DC=de))"
                      + ldap_user_filter() + ")")
    assert f.count("(") == f.count(")")
    # Konten mit Passwortwechsel (pwdLastSet=0) findet "Passwort vergessen?"
    # (Anmelden scheitert am Bind, Fehler 773)
    assert "pwdLastSet" not in f


MAILS = [(t, e) for t in ("Event", "IdentityVerificationJWT", "IdentityVerificationOTC") for e in ("html", "txt")]
GO_FIELDS = {"Event": [".DisplayName", ".Title", ".RemoteIP", '.Details "Action"'],
             "IdentityVerificationJWT": [".DisplayName", ".LinkURL", ".RevocationLinkURL", ".RemoteIP"],
             "IdentityVerificationOTC": [".DisplayName", ".OneTimeCode", ".RevocationLinkURL", ".RemoteIP"]}


def go_balanced(text):
    """Go-Template grob prüfen: jedes if/with/range hat sein end, keine Jinja-Reste."""
    actions = re.findall(r"\{\{-?\s*(.*?)\s*-?\}\}", text)
    opened = sum(1 for a in actions if re.match(r"(if|with|range)\b", a))
    closed = sum(1 for a in actions if a == "end")
    return opened == closed and "{%" not in text and "{#" not in text


@pytest.mark.parametrize("template, ext", MAILS)
@pytest.mark.parametrize("locale, words", [("de_DE", ("Hallo", "Diese Nachricht hat die Anmeldung von")),
                                           ("de_AT", ("Hallo", "Diese Nachricht")),
                                           ("en_GB", ("Hello", "This message was sent automatically")),
                                           ("fr_FR", ("Hello", "This message"))])
def test_mail_templates(template, ext, locale, words):
    """Mail-Vorlagen: Sprache aus customer.locale (de, sonst en), Kundenname statt Authelia-Branding."""
    entry = next(e for e in META["files"] if e["template"] == f"authelia/mail/{template}.{ext}.j2")
    assert entry["dest"] == f"{{{{ home }}}}/authelia/templates/{template}.{ext}"
    assert entry["reload"] == ["havora-identity-authelia.service"] and entry["restart"] is True
    config = copy.deepcopy(CONFIG)
    config["customer"]["locale"] = locale
    text = render(f"authelia/mail/{template}.{ext}.j2", config)
    for word in words:
        assert word in text
    assert "Authelia" not in text and "authelia.com" not in text
    # Kundenname als Go-Zeichenkette (Authelia maskiert ihn im HTML)
    assert '{{ "Muster \\u0026 S\\u00f6hne" }}' in text and "sso.muster.de" in text
    for field in GO_FIELDS[template]:
        assert field in text
    assert go_balanced(text)
    if ext == "html":
        assert text.startswith("<!DOCTYPE html>") and text.rstrip().endswith("</html>")
        assert 'src="https://sso.muster.de/static/media/logo.png"' in text and "#1E3A5F" in text
    if template == "IdentityVerificationOTC" and ext == "txt":
        # Code zwischen Strichlinien (so liest ihn auch der E2E-Test)
        assert re.search(r"-{20,}\s+\{\{ \.OneTimeCode \}\}\s+-{20,}", text)


def test_mail_config_and_assets():
    c = authelia()
    assert c["notifier"]["template_path"] == "/config/templates"
    assert c["server"]["asset_path"] == "/havora/assets/"
    container = render("havora-identity-authelia.container", quadlet=True)
    # Logo und Favicon aus havora-branding (nicht im Paket: Marke nicht
    # eingetragen, havora-testing ist kein Ort für das Logo)
    assert "Volume=%h/assets:/havora/assets:ro" in container
    assert "cp /usr/share/havora/branding/web/app-icon.png %h/assets/logo.png" in container
    assert "cp /usr/share/havora/branding/web/favicon.ico %h/assets/favicon.ico" in container
    assert not (MODULE / "assets").exists()
    config = copy.deepcopy(CONFIG)
    config["customer"]["locale"] = "en_US"
    assert authelia(config)["notifier"]["smtp"]["subject"] == "[Muster & Söhne] {title}"


def test_ldap_accounts_file():
    entry = next(e for e in META["files"] if e["template"] == "ldap-accounts.j2")
    assert entry["mode"] == "0600" and entry["dest"] == "{{ home }}/ldap-accounts"
    assert entry["reload"] == ["havora-identity-authelia.service"] and entry["restart"] is True
    lines = [line for line in render("ldap-accounts.j2").splitlines() if not line.startswith("#")]
    assert lines == ["havora-ldap-mail geheim-ldap_mail", "havora-ldap-cloud geheim-ldap_cloud"]
    assert [line for line in render("ldap-accounts.j2", accounts=[]).splitlines() if not line.startswith("#")] == []
    quadlet = render("havora-identity-samba-accounts.container", quadlet=True)
    assert "Volume=%h/ldap-accounts:/etc/havora/ldap-accounts:ro" in quadlet


def test_groups_filter_domain_users():
    """Domain Users (primäre Gruppe, nicht in member) für jeden Nutzer im Claim groups."""
    f = authelia()["authentication_backend"]["ldap"]["groups_filter"]
    # Verschachtelte Gruppen über LDAP_MATCHING_RULE_IN_CHAIN
    assert f == ("(&(|(member:1.2.840.113556.1.4.1941:={dn})(cn=Domain Users))"
                 "(|(sAMAccountType=268435456)(sAMAccountType=536870912)))")
    assert f.count("(") == f.count(")")


def test_when_created_claim():
    """Scope havora_ad: whenCreated als havora_ad_created, nur für Clients, die ihn anfordern."""
    chat = {"id": "matrix", "name": "Chat", "module": "chat", "secret": "oidc_matrix",
            "redirect_uris": ["https://account.muster.de/upstream/callback/X"],
            "scopes": ["openid", "profile", "email", "groups", "havora_ad"],
            "token_endpoint_auth_method": "client_secret_basic"}
    config = authelia(clients=CLIENTS + [chat])
    extra = config["authentication_backend"]["ldap"]["attributes"]["extra"]
    assert extra == {"whenCreated": {"name": "havora_ad_created", "value_type": "string"}}
    oidc = config["identity_providers"]["oidc"]
    assert oidc["scopes"] == {"havora_ad": {"claims": ["havora_ad_created"]}}
    assert oidc["claims_policies"]["havora_ad"]["custom_claims"] == {
        "havora_ad_created": {"attribute": "havora_ad_created"}}
    bulwark, matrix = oidc["clients"]
    assert "claims_policy" not in bulwark and matrix["claims_policy"] == "havora_ad"
    assert matrix["scopes"] == ["openid", "profile", "email", "groups", "havora_ad"]


def test_allowed_groups_policy():
    """allowed_groups (havora-core >= 0.13.0): eigene Policy, Standard deny, 2FA nur für die Gruppen."""
    chat = dict(CLIENTS[0], id="matrix-web", allowed_groups=["havora-chat-users", "Chef & Co"])
    nobody = dict(CLIENTS[0], id="leer", allowed_groups=[])
    everyone = dict(CLIENTS[0], id="alle", allowed_groups=None)
    oidc = authelia(clients=CLIENTS + [chat, nobody, everyone])["identity_providers"]["oidc"]
    policies = oidc["authorization_policies"]
    assert set(policies) == {"havora_matrix_web", "havora_leer"}
    assert policies["havora_matrix_web"] == {"default_policy": "deny", "rules": [
        {"policy": "two_factor", "subject": ["group:havora-chat-users", "group:Chef & Co"]}]}
    assert policies["havora_leer"]["default_policy"] == "deny"
    assert policies["havora_leer"]["rules"] == [{"policy": "deny", "networks": ["0.0.0.0/0", "::/0"]}]
    clients = {c["client_id"]: c for c in oidc["clients"]}
    assert clients["matrix-web"]["authorization_policy"] == "havora_matrix_web"
    assert clients["leer"]["authorization_policy"] == "havora_leer"
    # Ohne allowed_groups (bzw. älterer Kern): 2FA für alle
    assert clients["alle"]["authorization_policy"] == "two_factor"
    assert clients["bulwark"]["authorization_policy"] == "two_factor"
    assert "authorization_policies" not in authelia()["identity_providers"]["oidc"]


def test_without_clients_no_oidc():
    assert "identity_providers" not in authelia(clients=[])


def test_accounts_env_and_no_secret_in_quadlets():
    assert render("accounts.env.j2") == ("AUTHELIA_PASSWORD=geheim-authelia_ldap\nGPO_PASSWORD=geheim-gpo_admin\n"
                                      "BACKUP_PASSWORD=geheim-backup_admin\nINVITE_PASSWORD=geheim-invite_ldap\n")
    off = copy.deepcopy(CONFIG)
    off["identity"]["invite"]["enabled"] = False
    assert render("accounts.env.j2", off) == ("AUTHELIA_PASSWORD=geheim-authelia_ldap\nGPO_PASSWORD=geheim-gpo_admin\n"
                                           "BACKUP_PASSWORD=geheim-backup_admin\n")
    auth = render("havora-backup.auth.j2")
    assert auth == "username = havora-backup\npassword = geheim-backup_admin\ndomain = MUSTER\n"
    for entry in META["quadlets"]:
        assert "geheim-" not in render(entry["file"], quadlet=True)


def test_secret_files_private():
    private = {e["template"] for e in META["files"] if e.get("mode") == "0600"}
    assert {"authelia/configuration.yml.j2", "accounts.env.j2", "provision.env.j2", "ldap-accounts.j2",
            "users.json.j2", "havora-backup.auth.j2", "havora-gpo.auth.j2"} <= private


def test_schema():
    jsonschema.Draft202012Validator.check_schema(SCHEMA)
    identity = SCHEMA["properties"]["identity"]
    # $ref auf #/$defs/fqdn kommt aus dem Kernschema
    resolver = {"$defs": {"fqdn": {"type": "string"}}}
    validator = jsonschema.Draft202012Validator({**identity, **resolver})
    good = {"authelia": {"admin_groups": ["Domain Admins", "Havora Admins"], "consent": "explicit"},
            "samadcon": {"enabled": False, "language": "en"}}
    assert not list(validator.iter_errors(good))
    # entfernt (havora-core 0.13.2): nur noch der gemeinsame Abschnitt smtp
    for bad in ({"authelia": {"smtp": {"host": "x", "sender": "a@b.de"}}},
                {"samadcon": {"enabled": "ja"}},
                {"authelia": {"admin_groups": []}}):
        assert list(validator.iter_errors(bad)), bad


def test_proxy_routes():
    """Schnittstelle von havora-proxy: proxy.d/identity.caddy und proxy.d/admin/identity.caddy."""
    entries = {e["template"]: e for e in META["files"] if e["dest"].startswith("/etc/havora/proxy.d/")}
    assert set(entries) == {"proxy.caddy.j2", "proxy-admin.caddy.j2", "proxy-dc.caddy.j2", "proxy-start.caddy.j2"}
    assert entries["proxy-start.caddy.j2"]["dest"] == "/etc/havora/proxy.d/start/identity.caddy"
    with_proxy = dict(CONFIG, proxy={})
    for name, entry in entries.items():
        assert condition(entry["when"], with_proxy) and not condition(entry["when"], CONFIG)
        assert entry["reload"] == ["havora-proxy-reload.service"]
    # identity.sso folgt (ADR 0042): ohne öffentlichen Dienst, der die Anmeldung braucht, intern
    assert "import havora-route sso.muster.de internal unix//run/havora-proxy/authelia/authelia.sock\n" in \
        render("proxy.caddy.j2")
    assert "import havora-route sso.muster.de public unix//run/havora-proxy/authelia/authelia.sock\n" in \
        render("proxy.caddy.j2", dict(CONFIG, _public=["sso"]))
    admin = render("proxy-admin.caddy.j2", active={"identity", "proxy", "admin"})
    assert "import havora-auth" in admin and "reverse_proxy https://127.0.0.1:9443" in admin
    off = copy.deepcopy(CONFIG)
    off["identity"]["samadcon"]["enabled"] = False
    assert "handle" not in render("proxy-admin.caddy.j2", off)


def test_proxy_samadcon_under_ad():
    """SAMADCON unter /ad/ (ab 0.34.0): die Wurzel gehört havora-admin, ohne admin Weiterleitung."""
    admin = render("proxy-admin.caddy.j2", active={"identity", "proxy", "admin"})
    assert "@havora_samadcon path /ad/* /api/* /assets/* /favicon.svg\n" in admin
    assert "redir /ad /ad/ 308\n" in admin and "handle @havora_samadcon {" in admin
    # Kein handle ohne Pfad: das wäre die Wurzel von havora-admin
    assert "\nhandle {" not in admin
    alone = render("proxy-admin.caddy.j2", active={"identity", "proxy"})
    assert "\nhandle {\n\troute {\n\t\timport havora-auth\n\t\tredir * /ad/ 302\n\t}\n}" in alone


@pytest.mark.parametrize("active", [{"identity", "proxy", "admin"}, {"identity", "proxy"}])
def test_proxy_admin_handles_auth_first(active):
    """Jedes handle in proxy-admin.caddy beginnt mit der Anmeldung (havora-auth),
    auch die Weiterleitung der Wurzel ohne havora-admin (bis 0.38.0 ohne
    Anmeldung: 302 auf /ad/ vor Authelia, E2E Gesamt 2026-11-07). Außerhalb
    eines handle nur die Slash-Weiterleitung /ad -> /ad/."""
    text = render("proxy-admin.caddy.j2", active=active)
    lines = [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    handles = [i for i, line in enumerate(lines) if line.startswith("handle")]
    assert handles
    for i in handles:
        # Caddy sortiert Direktiven: redir, respond u. a. liefen vor
        # forward_auth. Deshalb nur reverse_proxy (nach forward_auth) direkt
        # im handle, alles andere in route mit der Anmeldung zuerst
        body = lines[i + 1:lines.index("}", i)]
        if body[0] == "\troute {":
            assert body[1] == "\t\timport havora-auth", body
        else:
            assert body[0] == "\timport havora-auth", body
            assert {line.split()[0] for line in body if line.startswith("\t") and not line.startswith("\t\t")} \
                <= {"import", "reverse_proxy", "}"}, body
    top = [line for line in lines if not line.startswith(("\t", "}", "handle"))]
    assert top == ["@havora_samadcon path /ad/* /api/* /assets/* /favicon.svg", "redir /ad /ad/ 308"]


def test_firewall_dnat_to_service_ip():
    """Samba über jede interne Schnittstelle: DNAT auf die Dienst-Adresse statt redirect."""
    nft = render("identity.nft.j2")
    rules = [line for line in nft.splitlines() if line.startswith("add rule inet host nat_prerouting")]
    assert len(rules) == 9
    for rule in rules:
        assert " meta nfproto ipv4 fib daddr type local " in rule
        assert "dnat ip to 10.91.0.210" in rule and "redirect" not in rule
        assert rule.split(" nat_prerouting ")[1].startswith(("iifname @internal_ifaces ", "iifname @wg_ifaces ",
                                                             "ip saddr @internal_v4 "))
    assert any(": tcp dport map { 53 : 10053," in r and "445 : 10445" in r for r in rules)
    assert any(": udp dport map { 53 : 10053, 88 : 10088" in r for r in rules)
    assert any("tcp dport 50000-50100 dnat ip to 10.91.0.210" in r for r in rules)
    # vom Server selbst weiter per redirect auf 127.0.0.1
    output = [line for line in nft.splitlines() if line.startswith("add rule inet host nat_output")]
    assert len(output) == 2 and all("ip daddr != 127.0.0.0/8" in r and "redirect" in r for r in output)
    # nie aus öffentlichen Quellen: alle Regeln hängen an internen Schnittstellen bzw. Netzen
    assert "public" not in nft


def test_firewall_samadcon_only_proxy():
    """SAMADCON glaubt Remote-User von der Dienst-Adresse; pasta setzt sie für jede Verbindung auf
    127.0.0.1:9443 des Hosts. Ohne Regel könnte jeder lokale Prozess (auch Container anderer Module
    über 169.254.1.3) Authelia und 2FA umgehen (ADR 0037, Muster havora-archive): nur hv-proxy und root."""
    nft = render("identity.nft.j2")
    rule = 'add rule inet host output oifname "lo" tcp dport 9443 ct state new ' \
        'meta skuid != { "hv-proxy", "root" } counter reject with tcp reset'
    assert rule in nft.splitlines()
    off = copy.deepcopy(CONFIG)
    off["identity"]["samadcon"]["enabled"] = False
    assert "9443" not in render("identity.nft.j2", off)


def test_firewall_only_internal_interfaces():
    """access.internal_interfaces: Samba nur über diese Karten (und wg0), nicht über interne Netze."""
    config = copy.deepcopy(CONFIG)
    config.setdefault("access", {})["internal_interfaces"] = ["eth1"]
    nft = render("identity.nft.j2", config)
    rules = [line for line in nft.splitlines() if line.startswith("add rule inet host nat_prerouting")]
    assert len(rules) == 6
    assert all(r.split(" nat_prerouting ")[1].startswith(("iifname @internal_ifaces ", "iifname @wg_ifaces "))
               for r in rules)
    assert "internal_v4" not in nft


def test_check_domain_registered():
    (entry,) = META["checks"]
    assert entry == {"run": "scripts/check-domain", "path": "identity/realm"}
    script = MODULE / entry["run"]
    assert script.is_file() and script.stat().st_mode & 0o111
    provision = render("havora-identity-samba-provision.container", quadlet=True)
    assert "Environment=PRIMARY_DOMAIN=muster.de" in provision
    assert "/var/lib/samba/havora-domain" in (MODULE / "scripts" / "provision").read_text()


def test_crowdsec_authelia():
    """Erfassung von Authelia aus dem Journal, eigener Parser und Szenario statt LePresidente/authelia."""
    lines = [line for line in (MODULE / "crowdsec" / "hub.txt").read_text().splitlines()
             if line and not line.startswith("#")]
    assert lines == ["remove collections LePresidente/authelia"]
    entry = next(e for e in META["files"] if e["template"] == "acquis.yaml.j2")
    assert entry["dest"] == "/etc/crowdsec/acquis.d/havora-identity.yaml"
    assert entry["reload"] == ["crowdsec.service"]
    assert condition(entry["when"], dict(CONFIG, crowdsec={})) and not condition(entry["when"], CONFIG)
    acquis = yaml.safe_load(render("acquis.yaml.j2"))
    assert acquis == {"source": "journalctl", "journalctl_filter": ["CONTAINER_NAME=havora-identity-authelia"],
                      "labels": {"type": "syslog"}}


def test_crowdsec_login():
    """Anmeldesperre (2026-12-19): Parser und Szenario havora/identity-login-*."""
    with_cs = dict(CONFIG, crowdsec={})
    dests = {}
    for name in ("crowdsec-login-parser.yaml.j2", "crowdsec-login-scenario.yaml.j2"):
        entry = next(e for e in META["files"] if e["template"] == name)
        assert condition(entry["when"], with_cs) and not condition(entry["when"], CONFIG)
        assert entry["check"][0] == "crowdsec" and "crowdsec.service" in entry["reload"]
        dests[name] = entry
    # Neues Szenario: sync entfernt die abgelöste Collection
    assert dests["crowdsec-login-scenario.yaml.j2"]["reload"][0] == "havora-crowdsec-sync.service"
    assert dests["crowdsec-login-parser.yaml.j2"]["dest"] == "/etc/crowdsec/parsers/s01-parse/havora-identity-login.yaml"
    parser = yaml.safe_load(render("crowdsec-login-parser.yaml.j2"))
    assert parser["name"] == "havora/identity-login-logs"
    assert parser["filter"] == "evt.Parsed.program == 'authelia'"
    pattern = parser["nodes"][0]["grok"]["pattern"]
    assert pattern.endswith(" remote_ip=%{IP:authelia_ip}$") and "by user '%{DATA:authelia_user}'" in pattern
    grok = (pattern.replace("%{TIMESTAMP_ISO8601:authelia_time}", r"[^\"]+").replace("%{WORD:authelia_level}", r"\w+")
            .replace("%{WORD:authelia_factor}", r"(?P<factor>\w+)").replace("%{DATA:authelia_user}", ".*?")
            .replace("%{IP:authelia_ip}", r"(?P<ip>[0-9.]+|[0-9a-f:]+)"))
    real = ('time="2026-12-18T23:03:01+01:00" level=error msg="Unsuccessful 1FA authentication attempt by user '
            "'chefin'\" error=\"authentication failed. Cause: error occurred performing bind: LDAP Result Code 49 "
            '\\"Invalid Credentials\\": 80090308: LdapErr: DSID-0C0903A9, comment: AcceptSecurityContext error, '
            'data 52e, v1db1" method=POST path=/api/firstfactor remote_ip=203.0.113.7')
    m = re.match(grok, real)
    assert m and m["factor"] == "1FA" and m["ip"] == "203.0.113.7"
    # Text im Nutzernamen kann die Adresse nicht vortäuschen
    forged = real.replace("'chefin'", "'x remote_ip=198.51.100.66'")
    assert re.match(grok, forged)["ip"] == "203.0.113.7"
    scenario = yaml.safe_load(render("crowdsec-login-scenario.yaml.j2"))
    assert scenario["name"] == "havora/identity-login-bf"
    # Profil havora_login_remediation in havora-crowdsec: havora/*-login-bf
    assert scenario["name"].startswith("havora/") and scenario["name"].endswith("-login-bf")
    assert (scenario["type"], scenario["capacity"], scenario["leakspeed"]) == ("leaky", 5, "2m")
    assert scenario["groupby"] == "evt.Meta.source_ip" and scenario["labels"]["remediation"] is True


def test_users_file():
    """Nutzer aus der Antwortdatei mit Erstpasswort; admin: true → Domain Admins."""
    assert META["user_passwords"] is True
    entry = next(e for e in META["files"] if e["template"] == "users.json.j2")
    assert entry["dest"] == "{{ home }}/users.json" and entry["owner"] == "hv-identity"
    # identity#109: Abgleich über havora-identity-accounts (ExecReload), kein Neustart von Authelia
    assert entry["reload"] == ["havora-identity-accounts.service"] and not entry.get("restart")
    config = dict(CONFIG, users=[
        # wirksame Konfiguration von havora-core 0.15.0: display_name und email gesetzt
        {"username": "anna.muster", "given_name": "Anna", "surname": "Müller-Lüdenscheidt",
         "display_name": "Dr. Anna <Müller>", "email": "anna@muster.de", "admin": True,
         "groups": ["Buchhaltung", "Domain Admins"]},
        {"username": "ben", "given_name": "Ben", "surname": "B", "display_name": "Ben B", "email": "ben@muster.de",
         "must_change_password": True},
    ])
    data = json.loads(render("users.json.j2", config))
    assert data["sso_url"] == "https://sso.muster.de"
    # Für das Einrichtungsblatt (ab 0.15.0): Kunde, Sprache, Webmail nur mit havora-mail
    assert data["customer"] == CONFIG["customer"]["name"] and data["locale"] == "de_DE"
    assert data["webmail_url"] is None
    assert json.loads(render("users.json.j2", dict(config, mail={})))["webmail_url"] == "https://webmail.muster.de"
    anna, ben = data["users"]
    assert anna == {"username": "anna.muster", "given_name": "Anna", "surname": "Müller-Lüdenscheidt",
                    "display_name": "Dr. Anna <Müller>", "email": "anna@muster.de",
                    "groups": ["Buchhaltung", "Domain Admins"], "must_change_password": False,
                    "password": "geheim-user_anna.muster"}
    assert ben["groups"] == [] and ben["password"] == "geheim-user_ben" and ben["must_change_password"] is True
    quadlet = render("havora-identity-samba-accounts.container", quadlet=True)
    assert "Volume=%h/users.json:/etc/havora/users.json:ro" in quadlet
    assert "Volume=/usr/share/havora/modules/identity/scripts/users:/usr/local/sbin/havora-users:ro" in quadlet


def test_unbound_asks_dc_for_ad_zone():
    """Host-unbound löst die AD-Zone beim DC auf (Samba DNS 127.0.0.1:10053), nicht beim Upstream."""
    realm = CONFIG["identity"]["realm"].lower()
    text = render("unbound.conf.j2")
    assert f'name: "{realm}"' in text and "stub-addr: 127.0.0.1@10053" in text
    assert f'domain-insecure: "{realm}"' in text and "do-not-query-localhost: no" in text
    meta = yaml.safe_load((MODULE / "module.yaml").read_text())
    entry = [f for f in meta["files"] if f["template"] == "unbound.conf.j2"][0]
    assert entry["dest"] == "/etc/unbound/unbound.conf.d/havora-identity.conf"
    assert entry["reload"] == ["unbound.service"]


def pki_config():
    """certificates: pki (havora-core >= 0.22.0 leitet identity.certificates internal-ca ab)."""
    config = copy.deepcopy(CONFIG)
    config["domain"] = {"primary": "firma.internal", "mode": "local", "hostnames": {}}
    config["identity"]["realm"] = "ad.firma.internal"
    config["identity"]["certificates"] = "internal-ca"
    config["certificates"] = "pki"
    config["proxy"] = {}
    return config


def test_ldaps_von_der_eigenen_ca():
    """LDAPS-Zertifikat des DC von havora-pki (ADR 0027): Site dc.<realm>, certsync mit Root als Anker."""
    entries = {e["template"]: e for e in META["files"]}
    dc, conf = entries["proxy-dc.caddy.j2"], entries["certsync.conf.j2"]
    timer = next(e for e in META["enable"] if isinstance(e, dict) and e["unit"] == "havora-identity-certsync.timer")
    config = pki_config()
    for entry in (dc, conf, timer):
        # Beide Aussteller (ADR 0018 Nachtrag 2026-11-11), nur mit havora-proxy
        assert condition(entry["when"], config)
        assert condition(entry["when"], dict(CONFIG, proxy={}))
        assert not condition(entry["when"], CONFIG)
    site = render("proxy-dc.caddy.j2", config)
    assert "\ndc.ad.firma.internal {" in site and "import havora-internal" in site and "*." not in site
    text = render("certsync.conf.j2", config)
    assert "\nNAMES=dc.ad.firma.internal\n" in text and "TLS_DIR=/srv/hv/identity/lib/private/tls" in text
    assert "\nROOT=/etc/havora/pki/root.pem\n" in text and "CA_PATH" not in text
    assert "\nHOST=dc.ad.firma.internal\n" in text and "\nCERTIFICATES=pki\n" in text
    # havora status: Prüfung des LDAPS-Zertifikats (scripts/certsync status)
    assert {"run": "scripts/certsync-status"} in META["status_checks"]
    assert os.access(MODULE / "scripts" / "certsync-status", os.X_OK)
    # Standardwert kommt aus certificates (havora-core), nicht aus dem Schema
    assert "default" not in SCHEMA["properties"]["identity"]["properties"]["certificates"]


def test_ldaps_von_lets_encrypt(monkeypatch):
    """certificates: letsencrypt (Entscheidung Thorsten 2026-11-11): Stufe 1 Wildcard *.<realm> per
    DNS-01, Stufe 2 dc.<realm> per TLS-ALPN-01; certsync mit der Wurzel aus dem Systemspeicher."""
    config = dict(CONFIG, proxy={}, certificates="letsencrypt")
    for stage, address in ((1, "*.ad.muster.de"), (2, "dc.ad.muster.de")):
        monkeypatch.setitem(FACTS, "cert", {"mode": "auto", "stage": stage, "issuer": "acme"})
        site = render("proxy-dc.caddy.j2", config)
        blocks = [line for line in site.splitlines() if line.endswith("{")]
        assert blocks == [f"{address} {{"], site
        assert "import havora-internal" in site and "error 404" in site
        text = render("certsync.conf.j2", config)
        assert f"\nCERT_STAGE={stage}\n" in text
        assert "\nNAMES=wildcard_.ad.muster.de dc.ad.muster.de\n" in text
        assert "\nCA_PATH=/etc/ssl/certs\n" in text and "ROOT=" not in text
        assert "\nHOST=dc.ad.muster.de\n" in text and "\nCERTIFICATES=letsencrypt\n" in text
    # proxy.acme.fallback off: immer Stufe 1
    monkeypatch.setitem(FACTS, "cert", {"mode": "off", "stage": 1, "issuer": "acme", "token": True})
    assert "\n*.ad.muster.de {" in render("proxy-dc.caddy.j2", config)
    # Großbuchstaben im Realm
    upper = copy.deepcopy(config)
    upper["identity"]["realm"] = "AD.Muster.DE"
    assert "\n*.ad.muster.de {" in render("proxy-dc.caddy.j2", upper)


def test_invite_quadlet_and_config():
    """Rechtetrennung: öffentlicher Teil ohne Geheimnisse, Helfer nur über den Unix-Socket."""
    pod = render("havora-identity.pod", quadlet=True)
    assert "9092" not in pod
    public = render("havora-identity-invite.container", quadlet=True)
    helper = render("havora-identity-invite-helper.container", quadlet=True)
    for content in (public, helper):
        assert setting(content, "Pod") == "havora-identity.pod" and setting(content, "ReadOnly") == "true"
        assert setting(content, "Image") == "registry.havora-it.de/havora-identity/samba:4.25"
        assert setting(content, "DropCapability") == "all"
        assert "%h/invite-socket:/run/havora-invite-socket" in re.findall(r"^Volume=(.*)$", content, re.MULTILINE)
    pv = re.findall(r"^Volume=(.*)$", public, re.MULTILINE)
    # Eigener Socket für Caddy (ab 0.40.0); nur das Verzeichnis der Willkommensseite, nicht das von Authelia
    assert "/run/havora-proxy/identity:/run/havora-invite-listen" in pv
    assert not any("authelia" in v or v.startswith("%h/invite:") or "helper.json" in v for v in pv)
    assert "Mount=" not in public and setting(public, "LogOpt") == "tag=havora-invite"
    assert "Requires=havora-identity-invite-helper.service" in public
    hv = re.findall(r"^Volume=(.*)$", helper, re.MULTILINE)
    assert "%h/authelia:/authelia" in hv and "%h/invite:/var/lib/havora-invite" in hv
    assert "Mount=type=image,source=registry.havora-it.de/havora-identity/authelia:4.39" in helper
    assert "PublishPort" not in helper
    cfg = json.loads(render("invite.json.j2"))
    assert cfg["listen"] == "unix:/run/havora-invite-listen/invite.sock"
    assert cfg["start_url"] == "https://start.muster.de" and "ldap" not in cfg and "geheim" not in json.dumps(cfg)
    assert cfg["links"][-1] == {"key": "sso", "url": "https://sso.muster.de"}
    # Seite „Zertifikat einrichten“ (pki.download, havora-pki >= 0.3.0)
    assert cfg["cert_url"] is None
    # Standard bei Let's Encrypt off (Entscheidung Thorsten 2026-11-11, havora-pki 0.9.0)
    for pki, mode, url in (({}, "public", None),
                           ({"download": "public"}, "public", "https://start.muster.de/zertifikat/"),
                           ({"download": "internal"}, "public", "https://ca.muster.de/zertifikat/"),
                           ({}, "local", "https://ca.muster.de/zertifikat/"),
                           ({"download": "off"}, "public", None),
                           ({"download": "public"}, "local", "https://ca.muster.de/zertifikat/")):
        with_pki = copy.deepcopy(CONFIG)
        with_pki["pki"] = pki
        with_pki["domain"] = dict(with_pki["domain"], mode=mode)
        assert json.loads(render("invite.json.j2", with_pki))["cert_url"] == url, (pki, mode)
    hcfg = json.loads(render("invite-helper.json.j2"))
    assert hcfg["ldap"]["user"] == "havora-invite" and hcfg["ldap"]["password"] == "geheim-invite_ldap"
    assert hcfg["ldap"]["base_dn"] == "DC=ad,DC=muster,DC=de" and hcfg["authelia"]["encryption_key"]
    entries = {e["template"]: e for e in META["files"]}
    assert entries["invite-helper.json.j2"]["mode"] == "0600" and entries["invite.json.j2"]["mode"] == "0640"
    off = copy.deepcopy(CONFIG)
    off["identity"]["invite"]["enabled"] = False
    assert "9092" not in render("havora-identity.pod", off, quadlet=True)
    assert "start." not in render("proxy.caddy.j2", off) and "start." not in render("proxy.caddy.j2")
    assert "handle" not in render("proxy-start.caddy.j2", off)
    for name in ("havora-identity-invite.container", "havora-identity-invite-helper.container"):
        q = next(e for e in META["quadlets"] if e["file"] == name)
        assert condition(q["when"], CONFIG) and not condition(q["when"], off)
    assert {"name": "invite_ldap", "type": "password", "rotate": "restart"} in META["secrets"]


def test_invite_route_without_token_in_log():
    # Pfade in der Site start.<domain> von havora-proxy: ab 0.32.0 nicht mehr die Wurzel (Startseite
    # von havora-proxy >= 0.17.0), sondern nur die Pfade des Dienstes und / mit Sitzungs-Cookie
    block = render("proxy-start.caddy.j2")
    assert not re.search(r"^(?!handle|@)\S+\s*\{", block, re.M) and block.count("{") == block.count("}")
    assert "handle {" not in block and "log_skip /i/*" in block
    assert "@havora_invite path /i/* /password /totp /static/invite.css" in block
    assert "\theader Cookie *__Host-havora_invite=*" in block
    assert block.count("handle @havora_invite") == 2
    assert "import havora-ratelimit invite 60 1m" in block
    # Baustein kommt aus dem Caddyfile von havora-proxy: proxy vor identity einrichten
    assert "proxy" in META["requires"]
    assert block.count("reverse_proxy unix//run/havora-proxy/identity/invite.sock") == 2
    assert "127.0.0.1" not in block and "havora-auth" not in block


def test_crowdsec_invite():
    with_cs = dict(CONFIG, crowdsec={})
    for name in ("crowdsec-invite-parser.yaml.j2", "crowdsec-invite-scenario.yaml.j2", "acquis-invite.yaml.j2"):
        entry = next(e for e in META["files"] if e["template"] == name)
        assert condition(entry["when"], with_cs) and not condition(entry["when"], CONFIG)
    parser = yaml.safe_load(render("crowdsec-invite-parser.yaml.j2"))
    assert parser["filter"] == "evt.Parsed.program == 'havora-invite'"
    pattern = parser["nodes"][0]["grok"]["pattern"]
    assert "%{IP:invite_ip}" in pattern
    scenario = yaml.safe_load(render("crowdsec-invite-scenario.yaml.j2"))
    assert scenario["type"] == "leaky" and scenario["groupby"] == "evt.Meta.source_ip"
    acquis = yaml.safe_load(render("acquis-invite.yaml.j2"))
    assert acquis["journalctl_filter"] == ["CONTAINER_NAME=havora-identity-invite"]
    assert acquis["labels"] == {"type": "syslog"}


# --- reservierte Namen havora-* --------------------------------------------

def test_samadcon_reserved_names():
    """SAMADCON 0.6.27: reservierte Präfixe/Namen und die OU der Platzhalter nur anzeigen."""
    content = render("havora-identity-samadcon.container", quadlet=True)
    assert "Environment=SAMADCON_RESERVED_PREFIXES=havora-\n" in content
    assert "Environment=SAMADCON_RESERVED_NAMES=havora\n" in content
    realm = CONFIG["identity"]["realm"].lower()
    base_dn = "DC=" + ",DC=".join(realm.split("."))
    assert f"Environment=SAMADCON_PROTECTED_OUS=OU=Havora-System,{base_dn}\n" in content


def test_authelia_users_filter_excludes_reserved():
    users_filter = yaml.safe_load(render("authelia/configuration.yml.j2"))[
        "authentication_backend"]["ldap"]["users_filter"]
    assert ldap_user_filter() in users_filter
    assert users_filter.count("(") == users_filter.count(")")
    assert "{username_attribute}={input}" in users_filter


def test_reserved_json():
    data = json.loads(render("reserved.json.j2"))
    base_dn = "DC=" + ",DC=".join(CONFIG["identity"]["realm"].lower().split("."))
    legacy = f"OU=Havora-System,{base_dn}"
    assert data == {**RESERVED, "base_dn": base_dn, "accounts": RESERVED_ACCOUNTS, "ou_dn": legacy,
                    "service_ou_dn": legacy, "system_ou_dn": legacy,
                    "service_group_dn": f"CN=havora-service-accounts,CN=Users,{base_dn}"}
    entry = next(e for e in META["files"] if e["template"] == "reserved.json.j2")
    assert entry["dest"] == "{{ home }}/reserved.json"
    assert "havora-identity-reserved.timer" in META["enable"]
    assert {"run": "scripts/reserved-status"} in META["status_checks"]
    accounts = (MODULE / "quadlet" / "havora-identity-samba-accounts.container").read_text()
    assert "Volume=%h/reserved.json:/etc/havora/reserved.json:ro" in accounts


def test_authelia_unix_socket():
    """Authelia nur über /run/havora-proxy/authelia/authelia.sock (ab 0.40.0, Entwurf ADR 0037)."""
    conf = render("authelia/configuration.yml.j2")
    assert "  address: unix:///run/havora-authelia/authelia.sock?umask=0111\n" in conf
    assert "tcp://" not in conf.split("server:")[1].split("log:")[0]
    q = render("havora-identity-authelia.container", quadlet=True)
    assert "/run/havora-proxy/authelia:/run/havora-authelia" in re.findall(r"^Volume=(.*)$", q, re.MULTILINE)
    health = setting(q, "HealthCmd")
    assert "/proc/net/unix" in health and "/run/havora-authelia/authelia.sock" in health and "http://127.0.0.1:9091" not in q
    assert "ExecStartPre=rm -f /run/havora-proxy/authelia/authelia.sock" in q
    # Verzeichnisse: Caddy über hv-proxy, havora-admin und Webmail-SSO über hv-sso (nur Durchgang)
    tmpfiles = (ROOT / "share/tmpfiles/havora-identity.conf").read_text().splitlines()
    assert "d /run/havora-proxy/identity 0750 hv-identity hv-proxy -" in tmpfiles
    assert "d /run/havora-proxy/authelia 0750 hv-identity hv-proxy -" in tmpfiles
    assert "a+ /run/havora-proxy/authelia - - - - group:hv-sso:--x" in tmpfiles
    assert "share/tmpfiles/havora-identity.conf usr/lib/tmpfiles.d" in (ROOT / "debian/havora-identity.install").read_text()
    assert "groupadd --system hv-sso" in (ROOT / "debian/havora-identity.postinst").read_text()
    assert META["enable"][0] == "havora-identity-rundir.service"
    unit = (ROOT / "debian/havora-identity.havora-identity-rundir.service").read_text()
    assert "ExecStart=/usr/bin/systemd-tmpfiles --create havora-identity.conf" in unit
    assert {"run": "scripts/authelia-status"} in META["status_checks"]


def test_authelia_status_script(tmp_path):
    import os
    """scripts/authelia-status fragt /api/health über den Unix-Socket (Checkmk-Format)."""
    import socket
    import subprocess
    import threading
    sock_path = tmp_path / "authelia.sock"
    env = dict(os.environ, HAVORA_AUTHELIA_SOCKET=str(sock_path))
    script = str(ROOT / "module/scripts/authelia-status")
    out = subprocess.run([script], env=env, capture_output=True, text=True, check=True).stdout
    assert out.startswith('2 "Identity_Authelia_Socket" - Socket') and "fehlt" in out
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(sock_path))
    server.listen(1)

    def answer():
        conn, _ = server.accept()
        conn.recv(4096)
        conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{"status":"OK"}')
        conn.close()
    t = threading.Thread(target=answer)
    t.start()
    out = subprocess.run([script], env=env, capture_output=True, text=True, check=True, timeout=20).stdout
    t.join()
    server.close()
    assert out.startswith('0 "Identity_Authelia_Socket" - Authelia antwortet')


def test_exposure():
    """ADR 0042: SSO folgt den öffentlichen Diensten, Verzeichnis und SAMADCON nie öffentlich."""
    assert META["hostnames"] == []
    entries = {e["id"]: e for e in META["exposure"]}
    assert set(entries) == {"sso", "dc", "samadcon"}
    assert entries["sso"]["class"] == "follows" and entries["sso"]["hostnames"] == ["sso"]
    assert entries["dc"]["class"] == entries["samadcon"]["class"] == "internal"
    assert not any(e.get("ports") for e in entries.values())
    for entry in entries.values():
        assert entry["label"]["de"] and entry["label"]["en"] and entry["reason"]["de"] and entry["reason"]["en"]
    assert condition(entries["samadcon"]["when"], CONFIG)


def test_dc_registers_only_ipv4():
    """Issue #67: Samba trägt nur die IPv4-Dienst-Adresse ins DNS ein, alte AAAA räumt der Start weg."""
    smb = render("smb.conf.j2")
    assert re.search(rf"^\s*interfaces = {re.escape(FACTS['service_ip'])}$", smb, re.MULTILINE)
    # Lauschen bleibt auf allen Adressen im Pod (pasta liefert an die Dienst-Adresse)
    assert not re.search(r"^\s*bind interfaces only\s*=", smb, re.MULTILINE)
    provision = (MODULE / "scripts" / "provision").read_text()
    assert '--option="interfaces = $HOST_IP"' in provision
    assert not [x for x in provision.splitlines() if "--host-ip6" in x and not x.lstrip().startswith("#")]
    samba = render("havora-identity-samba.container", quadlet=True).splitlines()
    assert ("Volume=/usr/share/havora/modules/identity/scripts/dns-ipv4:/usr/local/sbin/havora-dns-ipv4:ro"
            in samba)
    assert ("ExecStartPost=-/usr/bin/podman exec havora-identity-samba python3 /usr/local/sbin/havora-dns-ipv4"
            in samba)


def test_id_token_claims_policy():
    """id_token_claims (havora-core >= 0.136.0): eigene claims_policy mit id_token, havora_ad bleibt erhalten."""
    sign = dict(CLIENTS[0], id="sign", id_token_claims=["email", "email_verified", "name"])
    both = dict(CLIENTS[0], id="beides", id_token_claims=["name"],
                scopes=["openid", "profile", "email", "groups", "havora_ad"])
    oidc = authelia(clients=CLIENTS + [sign, both])["identity_providers"]["oidc"]
    policies = oidc["claims_policies"]
    assert policies["havora_sign"] == {"id_token": ["email", "email_verified", "name"]}
    assert policies["havora_beides"] == {"id_token": ["name"], "custom_claims": {
        "havora_ad_created": {"attribute": "havora_ad_created"}}}
    assert "havora_ad" in policies
    clients = {c["client_id"]: c for c in oidc["clients"]}
    assert clients["sign"]["claims_policy"] == "havora_sign"
    assert clients["beides"]["claims_policy"] == "havora_beides"
    assert "claims_policy" not in clients[CLIENTS[0]["id"]]


# --- Verzeichnis: OU-Baum und Gruppen der Module (ADR 0052) ---------------------

NEW_TREE = dict(CONFIG, _directory_layout="havora")
BASE = "DC=ad,DC=muster,DC=de"


def test_authelia_follows_directory_tree():
    """Bind-DN und Gruppe der Dienstkonten aus havora-core; Administrator & Co. ausgeschlossen (Frage 14)."""
    old = authelia()["authentication_backend"]["ldap"]
    assert old["user"] == f"CN=havora-authelia,OU=Havora-System,{BASE}"
    assert "(!(isCriticalSystemObject=TRUE))" in old["users_filter"]
    new = authelia(NEW_TREE)["authentication_backend"]["ldap"]
    assert new["user"] == f"CN=havora-authelia,OU=Service Accounts,OU=System,OU=Havora,{BASE}"
    assert f"(!(memberOf=CN=havora-service-accounts,OU=Groups,OU=System,OU=Havora,{BASE}))" in new["users_filter"]
    assert new["base_dn"] == BASE   # Suchbasis bleibt die Wurzel


def test_samadcon_follows_directory_tree():
    old = render("havora-identity-samadcon.container", quadlet=True)
    assert "SAMADCON_START_DN" not in old
    assert f"SAMADCON_PROTECTED_OUS=OU=Havora-System,{BASE}\nEnvironment=SAMADCON_LDAP_CA_FILE" in old
    new = render("havora-identity-samadcon.container", NEW_TREE, quadlet=True)
    assert (f"Environment=SAMADCON_PROTECTED_OUS=OU=System,OU=Havora,{BASE}\n"
            f"Environment=SAMADCON_START_DN=OU=Users,OU=Havora,{BASE}\nEnvironment=SAMADCON_LDAP_CA_FILE") in new


def test_directory_json():
    groups = [{"name": "havora-books-owners", "module": "books", "modules": ["books"], "kind": "access",
               "role": "groups", "description": "Havora: Inhaber", "initial_members": "admins",
               "marker": "havora:books"}]
    config = dict(CONFIG, _directory_groups=groups, users=[
        {"username": "anna", "admin": True}, {"username": "ben"}])
    data = json.loads(render("directory.json.j2", config))
    assert data["layout"] == "legacy" and data["mode"] == "dc" and data["redirect_defaults"] is True
    assert data["base_dn"] == BASE and data["groups"] == groups
    assert data["admins"] == ["anna"] and data["all_users"] == ["anna", "ben"]
    assert data["ous"]["groups"] == f"CN=Users,{BASE}"
    assert [n["role"] for n in data["tree"]][:2] == ["base", "users"]
    assert {n["role"]: n["protected"] for n in data["tree"]}["system"] is True
    off = dict(config, identity=dict(CONFIG["identity"], directory={"redirect_defaults": False}))
    assert json.loads(render("directory.json.j2", off))["redirect_defaults"] is False
    new = json.loads(render("directory.json.j2", dict(config, _directory_layout="havora")))
    assert new["layout"] == "havora" and new["ous"]["groups"] == f"OU=Groups,OU=Havora,{BASE}"
    # Units für den Neustart nach directory migrate (directory.refresh, havora-core 0.167.0)
    assert data["refresh"] == []
    refresh = [{"unit": "havora-archive-setup.service", "module": "archive"}]
    assert json.loads(render("directory.json.j2", dict(config, _directory_refresh=refresh)))["refresh"] == refresh


def test_module_declares_own_refresh_unit():
    """identity startet nach directory migrate seinen Abgleich (directory.json für core) neu."""
    assert META["directory"]["refresh"] == [{"unit": "havora-identity-directory.service"}]


def test_users_and_reserved_json_ous():
    config = dict(NEW_TREE, users=[])
    data = json.loads(render("users.json.j2", config))
    assert data["userou"] == f"OU=Users,OU=Havora,{BASE}" and data["groupou"] == f"OU=Groups,OU=Havora,{BASE}"
    reserved_json = json.loads(render("reserved.json.j2", NEW_TREE))
    assert reserved_json["ou_dn"] == f"OU=Reserved,OU=System,OU=Havora,{BASE}"
    assert reserved_json["service_ou_dn"] == f"OU=Service Accounts,OU=System,OU=Havora,{BASE}"
    assert reserved_json["system_ou_dn"] == f"OU=System,OU=Havora,{BASE}"
    assert reserved_json["service_group_dn"] == f"CN=havora-service-accounts,OU=Groups,OU=System,OU=Havora,{BASE}"
    assert json.loads(render("reserved.json.j2"))["ou_dn"] == f"OU=Havora-System,{BASE}"


def test_directory_module_contract():
    hook = META["hooks"]["apply"]
    assert hook["run"] == "scripts/apply-hook"
    assert "directory_layout != 'havora'" in hook["when"]
    # Ticket identity#100: einmal nach dem Update (Gruppen aus CN=Users umziehen, Abgleiche neu)
    assert "not exists('/var/lib/havora-identity/directory-refresh.json')" in hook["when"]
    assert {"run": "scripts/directory-status"} in META["status_checks"]
    assert "havora-identity-directory.timer" in META["enable"]
    assert {"file": "havora-identity-directory.container"} in META["quadlets"]
    for name in ("directory", "directory-status", "apply-hook"):
        assert os.access(MODULE / "scripts" / name, os.X_OK), name
    accounts = render("havora-identity-samba-accounts.container", quadlet=True)
    assert "Volume=%h/directory.json:/etc/havora/directory.json:ro" in accounts
    directory = render("havora-identity-directory.container", quadlet=True)
    assert "Exec=python3 /usr/local/sbin/havora-directory apply" in directory
    entry = next(f for f in META["files"] if f["template"] == "directory.json.j2")
    assert entry["reload"] == ["havora-identity-accounts.service"] and not entry.get("restart")


def test_accounts_reload_without_authelia_restart():
    """identity#109: Nutzer anlegen bzw. offboarden (users.json, directory.json) startet Authelia nicht neu.

    havora apply lädt havora-identity-accounts.service neu (try-reload-or-restart, die Unit hat
    ExecReload); das startet den Lauf havora-identity-samba-accounts beim Dienstnutzer und wartet
    auf sein Ende. Keine Datei, die nur die Nutzer betrifft, nennt Authelia.
    """
    import configparser
    for template in ("users.json.j2", "directory.json.j2"):
        entry = next(e for e in META["files"] if e["template"] == template)
        assert "havora-identity-authelia.service" not in entry["reload"], template
        assert entry["reload"] == ["havora-identity-accounts.service"] and not entry.get("restart"), template
    assert "havora-identity-accounts.service" in META["enable"]
    # Stufe instant: niemand wird getrennt, auch außerhalb des Fensters
    assert META["restart"]["units"]["havora-identity-accounts"] == {"class": "instant"}
    unit = configparser.ConfigParser(interpolation=None, strict=False)
    unit.optionxform = str
    unit.read_string((ROOT / "debian/havora-identity.havora-identity-accounts.service").read_text())
    service = unit["Service"]
    # Aktiv nach dem Start (sonst überspränge try-reload-or-restart das Neuladen), ExecStart tut nichts
    assert service["Type"] == "oneshot" and service["RemainAfterExit"] == "yes"
    assert service["ExecStart"] == "/bin/true"
    assert service["ExecReload"] == ("/usr/bin/systemctl --user -M hv-identity@ start "
                                     "havora-identity-samba-accounts.service")
    # Länger als der Lauf selbst (TimeoutStartSec=120), gilt auch für ExecReload
    accounts = render("havora-identity-samba-accounts.container", quadlet=True)
    assert "TimeoutStartSec=120" in accounts and int(service["TimeoutStartSec"]) > 120
    assert unit["Install"]["WantedBy"] == "multi-user.target"
    # Weiterhin vor jedem Start von Authelia (Ersteinrichtung, Neustart, Boot)
    authelia_unit = render("havora-identity-authelia.container", quadlet=True)
    assert "Requires=havora-identity-samba-accounts.service" in authelia_unit
    # Ohne RemainAfterExit: ein Lauf von accounts startet Authelia nicht neu (Requires= greift nur bei
    # Stop/Neustart einer aktiven Unit)
    assert not [line for line in accounts.splitlines() if line.startswith("RemainAfterExit")]
    assert "--name=havora-identity-accounts --no-enable --no-start --no-stop-on-upgrade" in \
        (ROOT / "debian/rules").read_text()


def test_regulation_per_ip():
    """Sperre je IP (#95), nur zweite Ebene hinter CrowdSec (2026-12-19)."""
    c = authelia()
    assert c["regulation"] == {"modes": ["ip"], "max_retries": 20, "find_time": "5m", "ban_time": "5m"}


def test_rate_limits_for_offices_behind_nat():
    """Ratenlimits je IP höher als die Vorgaben von Authelia 4.39 (#95)."""
    limits = authelia()["server"]["endpoints"]["rate_limits"]
    buckets = {name: [(b["period"], b["requests"]) for b in value["buckets"]] for name, value in limits.items()}
    assert buckets == {
        "second_factor_totp": [("1m", 60), ("10m", 300), ("1h", 1000)],
        "session_elevation_start": [("5m", 20), ("1h", 100)],
        "session_elevation_finish": [("10m", 20), ("1h", 100)],
    }
    # Authelia verlangt mindestens 10 s und mindestens eine Anfrage je Bucket
    for value in limits.values():
        assert all(b["requests"] > 0 and b["period"][-1] in "mh" for b in value["buckets"])


def _apply_hook(tmp_path, sync_rc, failed):
    """apply-hook mit Attrappen für python3 (directory sync) und systemctl."""
    home = tmp_path / "home"
    (home / "lib").mkdir(parents=True)
    (home / "lib" / "havora-admx.json").write_text("{}")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "systemctl.log"
    (bin_dir / "python3").write_text(f"#!/bin/sh\nexit {sync_rc}\n")
    (bin_dir / "systemctl").write_text(
        f'#!/bin/sh\necho "$*" >>{log}\n[ "$1" = is-failed ] && exit {0 if failed else 1}\nexit 0\n')
    for f in bin_dir.iterdir():
        f.chmod(0o755)
    env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", HAVORA_HOME=str(home))
    r = subprocess.run(["sh", str(MODULE / "scripts" / "apply-hook")], env=env, capture_output=True, text=True)
    return r, (log.read_text().splitlines() if log.exists() else [])


def test_apply_hook_resets_failed_directory_unit(tmp_path):
    # rel1223: directory failed aus der Ersteinrichtung, Hook gleicht erfolgreich ab -> reset-failed
    r, calls = _apply_hook(tmp_path, 0, failed=True)
    assert r.returncode == 0, r.stderr
    assert "reset-failed havora-identity-directory.service" in calls


def test_apply_hook_keeps_state_without_failure_or_on_error(tmp_path):
    r, calls = _apply_hook(tmp_path / "a", 0, failed=False)
    assert r.returncode == 0 and not any(c.startswith("reset-failed") for c in calls)
    r, calls = _apply_hook(tmp_path / "b", 1, failed=True)
    assert r.returncode == 0 and "WARNUNG Verzeichnis" in r.stdout
    assert not any(c.startswith("reset-failed") for c in calls)


def test_firewall_rollen_ueber_wireguard():
    """ADR 0056: DNAT auch über wg_ifaces; Mitarbeiter-Geräte nur DNS, Gerätetunnel das ganze AD."""
    lines = render("identity.nft.j2").splitlines()
    assert "add element inet host user_tcp { 53 }" in lines and "add element inet host user_udp { 53 }" in lines
    device_tcp = next(line for line in lines if line.startswith("add element inet host device_tcp"))
    for port in ("88", "389", "445", "636", "3268", "50000-50100"):
        assert port in device_tcp
    user = [line for line in lines if line.startswith("add element inet host user_")]
    assert all("389" not in line and "445" not in line and "88" not in line for line in user)
