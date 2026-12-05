"""havora-identity code: letzte Nachricht von Authelia an einen Nutzer (Mail aus, Entscheidung 2026-12-05)."""
import importlib.machinery
import importlib.util
import io
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
loader = importlib.machinery.SourceFileLoader("havora_identity_code", str(ROOT / "sbin/havora-identity"))
spec = importlib.util.spec_from_loader("havora_identity_code", loader)
tool = importlib.util.module_from_spec(spec)
loader.exec_module(tool)

TEXT = """Date: 2026-12-05 10:00:00 +0100 CET
Recipient: { Anna Muster anna@muster.de }
Subject: [Muster] Ihr Benutzerkonto
Body: Ihr Code: ALTCODE1

Date: 2026-12-05 10:05:00 +0100 CET
Recipient: { Bert bert@muster.de }
Subject: [Muster] Ihr Benutzerkonto
Body: Ihr Code: BERTCODE

Date: 2026-12-05 10:10:00 +0100 CET
Recipient: { Anna Muster anna@muster.de }
Subject: [Muster] Ihr Benutzerkonto
Body: Ihr Code: NEUCODE2
"""


def entry(monkeypatch, mail="anna@muster.de", error=None):
    found = {"samaccountname": ["anna"], "mail": [mail]} if mail else {"samaccountname": ["anna"]}
    monkeypatch.setattr(tool, "user_entry", lambda name, run=None: (None, error) if error else (found, None))
    monkeypatch.setattr(tool, "one", lambda e, attr, default=None: (e.get(attr) or [default])[0])


def test_latest_message_of_user(monkeypatch, tmp_path):
    entry(monkeypatch)
    path = tmp_path / "notification.txt"
    path.write_text(TEXT)
    out = io.StringIO()
    assert tool.code("anna", path=path, out=out) == 0
    text = out.getvalue()
    assert "NEUCODE2" in text and "ALTCODE1" not in text and "BERTCODE" not in text
    assert "persönlich" in text


def test_no_message_or_no_file(monkeypatch, tmp_path):
    entry(monkeypatch, mail="carla@muster.de")
    out = io.StringIO()
    assert tool.code("carla", path=tmp_path / "fehlt.txt", out=out) == 1
    assert "Keine Nachricht" in out.getvalue()


def test_unknown_user_and_without_mail(monkeypatch, tmp_path, capsys):
    entry(monkeypatch, error="Nutzerkonto x gibt es im AD nicht")
    assert tool.code("x", path=tmp_path / "n.txt") == 1
    entry(monkeypatch, mail=None)
    assert tool.code("anna", path=tmp_path / "n.txt") == 1
    assert "keine Mailadresse" in capsys.readouterr().err
