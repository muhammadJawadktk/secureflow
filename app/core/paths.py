"""Shared paths and settings."""
import os
from pathlib import Path

# SECUREFLOW_ROOT: writable copy of the data folders (Vercel only allows writes under /tmp).
ROOT = Path(os.environ.get("SECUREFLOW_ROOT") or Path(__file__).resolve().parents[2])

# Load .env before any setting below is read: `python -m app.run` imports this package
# (via app/__init__.py) before its main() runs.
try:
    from dotenv import load_dotenv

    load_dotenv(ROOT / ".env")
except ImportError:
    pass
DATA = ROOT / "data"
LAB = ROOT / "mcp_lab"
OUT = Path(os.environ.get("SECUREFLOW_OUT", ROOT / "out"))
MODEL = os.environ.get("SECUREFLOW_MODEL", "gemini-3.5-flash")
# The victim agent can use a different model so its traffic has its own quota.
VICTIM_MODEL = os.environ.get("SECUREFLOW_VICTIM_MODEL", MODEL)
MAX_FIX_ATTEMPTS = int(os.environ.get("SECUREFLOW_MAX_ATTEMPTS", "3"))
