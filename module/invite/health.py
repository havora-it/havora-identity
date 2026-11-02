"""Healthcheck des Containers havora-identity-invite (HealthCmd ohne Anführungszeichen: Quadlet)."""
import sys
import urllib.request

try:
    with urllib.request.urlopen("http://127.0.0.1:9092/health", timeout=5) as r:
        sys.exit(0 if r.read() == b"ok" else 1)
except OSError:
    sys.exit(1)
