"""proxy-admin.caddy mit echtem Caddy: ohne Anmeldung führt jeder Pfad von
admin.<domain> zu Authelia, mit Anmeldung zu SAMADCON bzw. havora-admin.

Caddy sortiert Direktiven selbst (redir und respond vor forward_auth); das
fängt nur ein echter Caddy. Authelia und SAMADCON sind Stubs im selben Caddy.
Aufruf mit Podman (ohne Netz nach außen, Port nur auf 127.0.0.1):

  HAVORA_TEST_CADDY_IMAGE=docker.io/library/caddy:2.11 python3 -m pytest tests/test_caddy.py

Ohne HAVORA_TEST_CADDY_IMAGE oder ohne podman übersprungen.
"""
import os
import re
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request

import pytest

from test_module import render

IMAGE = os.environ.get("HAVORA_TEST_CADDY_IMAGE")
pytestmark = pytest.mark.skipif(not IMAGE or not shutil.which("podman"),
                                reason="HAVORA_TEST_CADDY_IMAGE (mit podman) nicht gesetzt")

# Stub für Authelia (forward_auth: 200 mit Sitzung, sonst 302 nach sso) und
# SAMADCON; havora-auth wie in havora-proxy, Ziel ist der Stub
CADDYFILE = """\
{
	admin off
	auto_https off
}
(havora-auth) {
	forward_auth 127.0.0.1:19091 {
		uri /api/authz/forward-auth
		copy_headers Remote-User Remote-Groups
	}
}
:19091 {
	@session header Cookie *authelia_session=ok*
	route {
		respond @session 200
		redir * https://sso.muster.de/?rd=x 302
	}
}
:19443 {
	respond "SAMADCON {uri}" 200
}
http://admin.muster.de:18080 {
	import /etc/caddy/identity.caddy
	import /etc/caddy/admin.caddy
}
"""
# Wie havora-admin (proxy-admin.caddy.j2): Wurzel mit Anmeldung
ADMIN_ROOT = "handle {\n\timport havora-auth\n\trespond \"havora-admin\" 200\n}\n"
PATHS = ("/", "/ad/", "/ad/users", "/api/v1/users", "/%61pi/v1/users", "//api/v1/users", "/assets/x.js",
         "/favicon.svg", "/AD/", "/api", "/assets", "/irgendwas", "/ad/../", "/ad;x")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(params=[False, True], ids=["ohne-admin", "mit-admin"])
def caddy(request, tmp_path):
    admin = request.param
    active = {"identity", "proxy", "admin"} if admin else {"identity", "proxy"}
    snippet = render("proxy-admin.caddy.j2", active=active)
    # SAMADCON-Ziel auf den Stub (HTTP statt HTTPS mit eigenem Zertifikat)
    snippet, count = re.subn(r"\treverse_proxy https://127\.0\.0\.1:9443 \{\n.*?\n\t\}\n",
                             "\treverse_proxy 127.0.0.1:19443\n", snippet, flags=re.S)
    assert count == 1
    (tmp_path / "identity.caddy").write_text(snippet)
    (tmp_path / "admin.caddy").write_text(ADMIN_ROOT if admin else "")
    (tmp_path / "Caddyfile").write_text(CADDYFILE)
    port = free_port()
    name = f"havora-identity-test-caddy-{port}"
    run = subprocess.run(["podman", "run", "-d", "--rm", "--name", name, "-p", f"127.0.0.1:{port}:18080",
                          "-v", f"{tmp_path}:/etc/caddy:ro,z", IMAGE,
                          "caddy", "run", "--config", "/etc/caddy/Caddyfile"], capture_output=True, text=True)
    assert run.returncode == 0, run.stderr
    opener = urllib.request.build_opener(NoRedirect)

    def get(path, session=False):
        headers = {"Host": "admin.muster.de"}
        if session:
            headers["Cookie"] = "authelia_session=ok"
        request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers=headers)
        try:
            with opener.open(request, timeout=5) as response:
                return response.status, response.headers.get("Location", ""), response.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.headers.get("Location", ""), ""
    try:
        deadline = time.time() + 30
        while True:
            try:
                get("/")
                break
            except OSError:
                if time.time() > deadline:
                    logs = subprocess.run(["podman", "logs", name], capture_output=True, text=True).stderr
                    raise AssertionError(logs[-2000:])
                time.sleep(0.3)
        yield admin, get
    finally:
        subprocess.run(["podman", "rm", "-f", name], capture_output=True)


def test_ohne_anmeldung_zu_authelia(caddy):
    """Jeder Pfad ohne Sitzung: 302 nach sso (bis havora-identity 0.38.0
    ohne havora-admin: / auf /ad/ vor der Anmeldung). Einzige Ausnahme die
    Slash-Weiterleitung /ad -> /ad/."""
    _, get = caddy
    for path in PATHS:
        status, location, _ = get(path)
        assert (status, location) == (302, "https://sso.muster.de/?rd=x"), path
    status, location, _ = get("/ad")
    assert status == 308 and location.endswith("/ad/")


def test_mit_anmeldung(caddy):
    admin, get = caddy
    status, _, body = get("/ad/", session=True)
    assert status == 200 and body == "SAMADCON /ad/"
    status, _, body = get("/api/v1/users", session=True)
    assert status == 200 and body == "SAMADCON /api/v1/users"
    status, location, body = get("/", session=True)
    if admin:
        assert status == 200 and body == "havora-admin"
    else:
        assert status == 302 and location.endswith("/ad/")
