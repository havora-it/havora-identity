"""Healthcheck der Container havora-identity-invite (HTTP) bzw. -helper (Argument helper: Socket)."""
import sys
import urllib.request

try:
    if sys.argv[1:] == ["helper"]:
        sys.path.insert(0, "/opt/havora-invite")
        import invite_helper
        sys.exit(0 if invite_helper.call({"op": "ping"}, timeout=5).get("ok") else 1)
    with urllib.request.urlopen("http://127.0.0.1:9092/health", timeout=5) as r:
        sys.exit(0 if r.read() == b"ok" else 1)
except (OSError, ValueError):
    sys.exit(1)
