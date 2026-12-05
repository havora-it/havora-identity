"""Checkmk-Steuerung des DC-Containers (cmk-push-agent container-apps).

Im Container havora-identity-samba läuft nur das Plugin samba-ad-dc, keine
anderen App-Plugins, die zufällig etwas im Image erkennen.
"""
from pathlib import Path

QUADLET = Path(__file__).resolve().parent.parent / "module" / "quadlet"


def test_samba_only_samba_ad_dc():
    lines = (QUADLET / "havora-identity-samba.container").read_text().splitlines()
    labels = [line for line in lines if line.startswith("Label=org.bashclub.cmk-push-agent.plugins=")]
    assert labels == ["Label=org.bashclub.cmk-push-agent.plugins=samba-ad-dc"]
