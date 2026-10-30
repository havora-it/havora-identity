"""Modul identity: Templates und Quadlets rendern und prüfen.

Rendert wie havora-core (Jinja2, StrictUndefined, gleiche Globals und
Filter), aber ohne dessen Paket: Die CI darf das private freehold-core nicht
lesen. Gegen das echte havora-core rendert tests/render.py (lokal, mit
authelia validate-config und quadlet -dryrun).
"""
import copy
import ipaddress
import json
import re
from pathlib import Path

import jinja2
import jsonschema
import pytest
import yaml

MODULE = Path(__file__).resolve().parent.parent / "module"
META = yaml.safe_load((MODULE / "module.yaml").read_text())
SCHEMA = json.loads((MODULE / "schema.json").read_text())
FACTS = {"service_ip": "10.91.0.210", "wireguard_ip": "10.77.0.1"}
CONFIG = {
    "customer": {"id": "muster", "name": "Muster & Söhne", "timezone": "Europe/Berlin"},
    "domain": {"primary": "muster.de", "hostnames": {}},
    "identity": {
        "realm": "ad.muster.de", "netbios_domain": "MUSTER", "certificates": "letsencrypt",
        "functional_level": "2016",
        "authelia": {"admin_groups": ["Domain Admins"], "consent": "pre-configured", "log_level": "info",
                     "smtp": {"host": "smtp.example.net", "encryption": "starttls", "username": "sso@muster.de",
                              "password": "secret:smtp_password", "sender": "Anmeldung <sso@muster.de>"}},
        "samadcon": {"enabled": True, "language": "de"},
    },
}
CLIENTS = [{"id": "bulwark", "name": "Webmail", "module": "mail", "secret": "oidc_bulwark",
            "redirect_uris": ["https://mail.muster.de/oauth/callback"], "scopes": ["openid", "profile", "email"],
            "token_endpoint_auth_method": "client_secret_basic"}]
RULES = ("Notify=healthy", "HealthOnFailure=kill", "Restart=on-failure", "RestartSec=", "MemoryHigh=", "MemoryMax=")


def env(directory, config, clients):
    def hostname(name):
        return f"{config['domain']['hostnames'].get(name, name)}.{config['domain']['primary']}"

    e = jinja2.Environment(loader=jinja2.FileSystemLoader(str(directory)), undefined=jinja2.StrictUndefined,
                           keep_trailing_newline=True, autoescape=False)
    e.filters["ip"] = lambda v: str(ipaddress.ip_interface(v).ip)
    e.filters["network"] = lambda v: str(ipaddress.ip_interface(v).network)
    e.filters["pbkdf2_sha512"] = lambda v: f"$pbkdf2-sha512$310000$salz${v}"
    e.globals.update(config=config, facts=FACTS, module=META, home="/srv/hv/identity", hostname=hostname,
                     secret=lambda name: f"geheim-{name}", oidc_clients=clients)
    return e


def render(name, config=None, clients=CLIENTS, quadlet=False):
    config = config or CONFIG
    return env(MODULE / ("quadlet" if quadlet else "templates"), config, clients).get_template(name).render()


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
        del config["identity"]["authelia"]["smtp"]
    else:
        config["identity"]["authelia"]["smtp"].update(smtp)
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
    assert "127.0.0.1:9091:9091/tcp" in ports and "127.0.0.1:9443:8443/tcp" in ports
    assert "10.91.0.210:10389:389/tcp" in ports and "10.91.0.210:10636:636/tcp" in ports
    # Nur 127.0.0.1 und die Dienst-Adresse; wg0 und weitere Netzwerkkarten per DNAT
    assert {p.split(":")[0] for p in ports} == {"127.0.0.1", "10.91.0.210"}
    assert "127.0.0.1:10445:445/tcp" in ports and "10.91.0.210:50000-50100:50000-50100/tcp" in ports
    assert setting(pod, "Network") == "pasta:-a,10.91.0.210,--map-host-loopback,169.254.1.3"
    assert setting(pod, "DNS") == "127.0.0.1"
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


def test_authelia_config():
    c = authelia()
    ldap = c["authentication_backend"]["ldap"]
    assert ldap["implementation"] == "activedirectory"
    assert ldap["address"] == "ldaps://dc.ad.muster.de:636"
    assert ldap["base_dn"] == "DC=ad,DC=muster,DC=de"
    assert ldap["user"] == "CN=havora-authelia,CN=Users,DC=ad,DC=muster,DC=de"
    assert ldap["password"] == "geheim-authelia_ldap"
    assert c["authentication_backend"]["password_reset"]["disable"] is True
    assert c["access_control"]["default_policy"] == "two_factor"
    assert c["access_control"]["rules"][0] == {"domain": "admin.muster.de", "policy": "two_factor",
                                                "subject": ["group:Domain Admins"]}
    assert c["access_control"]["rules"][1] == {"domain": "admin.muster.de", "policy": "deny"}
    assert c["session"]["cookies"] == [{"domain": "muster.de", "authelia_url": "https://sso.muster.de"}]
    assert c["storage"]["local"]["path"] == "/config/db.sqlite3"
    assert c["webauthn"]["disable"] is False and c["webauthn"]["display_name"] == "Muster & Söhne"
    assert c["server"]["endpoints"]["authz"]["forward-auth"]["implementation"] == "ForwardAuth"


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
    assert smtp["subject"] == "[Muster & Söhne] {title}"
    assert ("tls" in smtp) == (encryption != "none")
    assert smtp.get("disable_require_tls", False) == (encryption == "none")


def test_smtp_port_and_without_login():
    config = with_smtp(port=2525)
    del config["identity"]["authelia"]["smtp"]["username"]
    del config["identity"]["authelia"]["smtp"]["password"]
    smtp = authelia(config)["notifier"]["smtp"]
    assert smtp["address"] == "submission://smtp.example.net:2525"
    assert "username" not in smtp and "password" not in smtp


def test_without_relay_filesystem_and_notice():
    config = with_smtp(remove=True)
    notifier = authelia(config)["notifier"]
    assert notifier["filesystem"] == {"filename": "/config/notification.txt"} and "smtp" not in notifier
    (notice,) = META["notices"]
    assert notice["path"] == "identity/authelia/smtp"
    assert condition(notice["when"], config) and not condition(notice["when"], CONFIG)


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


def test_groups_filter_domain_users():
    """Domain Users (primäre Gruppe, nicht in member) für jeden Nutzer im Claim groups."""
    f = authelia()["authentication_backend"]["ldap"]["groups_filter"]
    assert f == "(&(|(member={dn})(cn=Domain Users))(|(sAMAccountType=268435456)(sAMAccountType=536870912)))"
    assert f.count("(") == f.count(")")


def test_without_clients_no_oidc():
    assert "identity_providers" not in authelia(clients=[])


def test_accounts_env_and_no_secret_in_quadlets():
    assert render("accounts.env.j2") == "AUTHELIA_PASSWORD=geheim-authelia_ldap\n"
    for entry in META["quadlets"]:
        assert "geheim-" not in render(entry["file"], quadlet=True)


def test_secret_files_private():
    private = {e["template"] for e in META["files"] if e.get("mode") == "0600"}
    assert {"authelia/configuration.yml.j2", "accounts.env.j2", "provision.env.j2"} <= private


def test_schema():
    jsonschema.Draft202012Validator.check_schema(SCHEMA)
    identity = SCHEMA["properties"]["identity"]
    # $ref auf #/$defs/fqdn kommt aus dem Kernschema
    resolver = {"$defs": {"fqdn": {"type": "string"}}}
    validator = jsonschema.Draft202012Validator({**identity, **resolver})
    good = {"authelia": {"smtp": {"host": "smtp.example.net", "port": 587, "encryption": "tls",
                                  "username": "u", "password": "secret:smtp_password", "sender": "a <b@c.de>"},
                         "admin_groups": ["Domain Admins", "Havora Admins"], "consent": "explicit"},
            "samadcon": {"enabled": False, "language": "en"}}
    assert not list(validator.iter_errors(good))
    for bad in ({"authelia": {"smtp": {"host": "x", "sender": "a@b.de", "encryption": "ssl"}}},
                {"authelia": {"smtp": {"host": "x", "sender": "a@b.de", "password": "klartext"}}},
                {"authelia": {"smtp": {"host": "x"}}},
                {"samadcon": {"enabled": "ja"}},
                {"authelia": {"admin_groups": []}}):
        assert list(validator.iter_errors(bad)), bad


def test_proxy_routes():
    """Schnittstelle von havora-proxy: proxy.d/identity.caddy und proxy.d/admin/identity.caddy."""
    entries = {e["template"]: e for e in META["files"] if e["dest"].startswith("/etc/havora/proxy.d/")}
    assert set(entries) == {"proxy.caddy.j2", "proxy-admin.caddy.j2"}
    with_proxy = dict(CONFIG, proxy={})
    for entry in entries.values():
        assert condition(entry["when"], with_proxy) and not condition(entry["when"], CONFIG)
        assert entry["reload"] == ["havora-proxy-reload.service"]
    assert "import havora-route sso.muster.de public 127.0.0.1:9091\n" in render("proxy.caddy.j2")
    admin = render("proxy-admin.caddy.j2")
    assert "import havora-auth" in admin and "reverse_proxy https://127.0.0.1:9443" in admin
    off = copy.deepcopy(CONFIG)
    off["identity"]["samadcon"]["enabled"] = False
    assert "handle" not in render("proxy-admin.caddy.j2", off)


def test_firewall_dnat_to_service_ip():
    """Samba über jede interne Schnittstelle: DNAT auf die Dienst-Adresse statt redirect."""
    nft = render("identity.nft.j2")
    rules = [line for line in nft.splitlines() if line.startswith("add rule inet host nat_prerouting")]
    assert len(rules) == 6
    for rule in rules:
        assert " meta nfproto ipv4 fib daddr type local " in rule
        assert "dnat ip to 10.91.0.210" in rule and "redirect" not in rule
        assert rule.split(" nat_prerouting ")[1].startswith(("iifname @internal_ifaces ", "ip saddr @internal_v4 "))
    assert any(": tcp dport map { 53 : 10053," in r and "445 : 10445" in r for r in rules)
    assert any(": udp dport map { 53 : 10053, 88 : 10088" in r for r in rules)
    assert any("tcp dport 50000-50100 dnat ip to 10.91.0.210" in r for r in rules)
    # vom Server selbst weiter per redirect auf 127.0.0.1
    output = [line for line in nft.splitlines() if line.startswith("add rule inet host nat_output")]
    assert len(output) == 2 and all("ip daddr != 127.0.0.0/8" in r and "redirect" in r for r in output)
    # nie aus öffentlichen Quellen: alle Regeln hängen an internen Schnittstellen bzw. Netzen
    assert "public" not in nft


def test_check_domain_registered():
    (entry,) = META["checks"]
    assert entry == {"run": "scripts/check-domain", "path": "identity/realm"}
    script = MODULE / entry["run"]
    assert script.is_file() and script.stat().st_mode & 0o111
    provision = render("havora-identity-samba-provision.container", quadlet=True)
    assert "Environment=PRIMARY_DOMAIN=muster.de" in provision
    assert "/var/lib/samba/havora-domain" in (MODULE / "scripts" / "provision").read_text()


def test_crowdsec_authelia():
    """Erfassung von Authelia aus dem Journal für die Hub-Collection LePresidente/authelia."""
    lines = [line for line in (MODULE / "crowdsec" / "hub.txt").read_text().splitlines()
             if line and not line.startswith("#")]
    assert lines == ["collections LePresidente/authelia"]
    entry = next(e for e in META["files"] if e["template"] == "acquis.yaml.j2")
    assert entry["dest"] == "/etc/crowdsec/acquis.d/havora-identity.yaml"
    assert entry["reload"] == ["crowdsec.service"]
    assert condition(entry["when"], dict(CONFIG, crowdsec={})) and not condition(entry["when"], CONFIG)
    acquis = yaml.safe_load(render("acquis.yaml.j2"))
    assert acquis == {"source": "journalctl", "journalctl_filter": ["CONTAINER_NAME=havora-identity-authelia"],
                      "labels": {"type": "syslog"}}
    authelia_unit = render("havora-identity-authelia.container", quadlet=True)
    # Der Parser LePresidente/authelia-logs erwartet das Programm authelia
    assert setting(authelia_unit, "LogOpt") == "tag=authelia"
    assert authelia()["log"]["format"] == "text"
