"""Bibliothek des Moduls (module/lib) aus dem Quellbaum statt aus dem installierten Paket."""
import os
from pathlib import Path

os.environ.setdefault("HAVORA_IDENTITY_LIB", str(Path(__file__).resolve().parent.parent / "module" / "lib"))
