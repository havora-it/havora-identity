#!/usr/bin/python3
"""Rendert Dateien und Quadlets des Moduls identity mit dem echten havora-core.

Für Prüfungen außerhalb der CI (die das private freehold-core nicht lesen
darf): authelia validate-config, quadlet -dryrun. Secrets werden zufällig
erzeugt, Fakten fest vorgegeben.

Aufruf: render.py <freehold-core> <ausgabe> [antwortdatei] [secrets.yaml]
"""
import shutil
import sys
import tempfile
from pathlib import Path

here = Path(__file__).resolve().parent
core = Path(sys.argv[1]).resolve()
out = Path(sys.argv[2])
answers_file = Path(sys.argv[3]) if len(sys.argv) > 3 else here / "fixtures-answers.yaml"
sys.path.insert(0, str(core))

import yaml  # noqa: E402

from havora import secretgen  # noqa: E402
from havora.check import active_modules, check  # noqa: E402
from havora.modules import load_modules  # noqa: E402
from havora.plan import ldap_accounts, oidc_clients  # noqa: E402
from havora.render import Renderer  # noqa: E402
from havora.schema import compose  # noqa: E402
from havora.secretstore import SecretStore  # noqa: E402

FACTS = {"service_ip": "10.91.0.210", "wireguard_ip": "10.77.0.1", "internal_addresses": ["10.91.0.210"],
         "resolved": False, "networkmanager": True}

work = Path(tempfile.mkdtemp())
modules_dir = work / "modules"
shutil.copytree(core / "modules" / "host", modules_dir / "host")
shutil.copytree(here.parent / "module", modules_dir / "identity")
shutil.copytree(here / "vm" / "oidctest", modules_dir / "oidctest")
modules = load_modules(modules_dir)
schema, owners = compose(modules)
answers = yaml.safe_load(answers_file.read_text())
secrets = {"smtp_password": "smtp-test", "desec_token": "x"}
result = check(answers, secrets, schema, owners, modules)
for finding in result.findings:
    print(finding, file=sys.stderr)
if not result.ok:
    sys.exit(1)
active = active_modules(result.config, modules)
store = SecretStore(work / "state", secrets)
clients = oidc_clients(active, result.config, FACTS, store)
accounts = ldap_accounts(active, result.config, FACTS, store)
for module in active.values():
    wanted = module.meta["secrets"] + [{"name": c["secret"], "type": "password"}
                                       for c in clients if c["module"] == module.name]
    wanted += [{"name": a["secret"], "type": "password"} for a in accounts if a["module"] == module.name]
    for s in wanted:
        if store.get(s["name"]) is None:
            store.put(s["name"], secretgen.generate(s["type"], s.get("bits")))
module = modules["identity"]
renderer = Renderer(module, result.config, FACTS, store, clients, accounts)
out.mkdir(parents=True, exist_ok=True)
for entry in module.meta["files"]:
    target = out / "files" / renderer.expression(entry["dest"]).lstrip("/")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(renderer.template(entry["template"]))
for entry in module.meta["quadlets"]:
    if "when" in entry and not renderer.condition(entry["when"]):
        continue
    target = out / "quadlet" / entry["file"]
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(renderer.quadlet(entry["file"]))
for c in clients:
    (out / f"client-{c['id']}.secret").write_text(store.get(c["secret"]))
print(f"gerendert nach {out}")
