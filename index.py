"""Vercel entry point for SecureFlow (also runs locally: uvicorn index:app).

Vercel's code folder is read-only, so on Vercel the data folders the agents write to
are copied to /tmp at start up. Gemini runs through a Google AI Studio API key
(GOOGLE_API_KEY), so no Google Cloud project is needed.
"""
import json
import os
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

if os.environ.get("VERCEL"):
    work = Path("/tmp/secureflow")
    if not (work / ".ready").exists():
        for d in ("data", "mcp_lab", "sample_repo"):
            shutil.copytree(HERE / d, work / d, dirs_exist_ok=True)
        (work / "scanned").mkdir(parents=True, exist_ok=True)
        (work / ".ready").touch()
    os.environ.setdefault("SECUREFLOW_ROOT", str(work))
    os.environ.setdefault("SECUREFLOW_OUT", str(work / "out"))
    os.environ.setdefault("SECUREFLOW_DEMO_SEED", "1")  # start from the real recorded runs
    os.environ.setdefault("GOOGLE_GENAI_USE_VERTEXAI", "False")
    os.environ.setdefault("SECUREFLOW_MODEL", "gemini-3.5-flash-lite")
    os.environ.setdefault("SECUREFLOW_THINKING", "low")
    # Google Cloud services (Firestore, and DLP on a billed project): paste a service account
    # key JSON into the GOOGLE_CREDENTIALS_JSON environment variable.
    cred = os.environ.get("GOOGLE_CREDENTIALS_JSON", "").strip()
    if cred:
        key = Path("/tmp/gcp-service-account.json")
        key.write_text(cred)
        os.environ.setdefault("GOOGLE_APPLICATION_CREDENTIALS", str(key))
        os.environ.setdefault("GOOGLE_CLOUD_PROJECT", json.loads(cred).get("project_id", ""))
        os.environ.setdefault("SECUREFLOW_FIRESTORE", "1")
    # Bandit, pytest, pip-audit and the MCP servers run as subprocesses: give them our packages.
    os.environ["PYTHONPATH"] = os.pathsep.join([str(HERE)] + [p for p in sys.path if p and Path(p).is_dir()])

from fastapi import FastAPI  # noqa: E402
from fastapi.responses import RedirectResponse  # noqa: E402

from app.dashboard_api import router  # noqa: E402

app = FastAPI(title="SecureFlow", description="AI agents that find security holes, fix them, and prove every fix.")
app.include_router(router)


@app.get("/", include_in_schema=False)
def home() -> RedirectResponse:
    return RedirectResponse("/dashboard")


@app.get("/health")
def health() -> dict:
    return {"ok": True, "gemini_key": bool(os.environ.get("GOOGLE_API_KEY")),
            "github_pr": bool(os.environ.get("GITHUB_TOKEN") and os.environ.get("GITHUB_REPO")),
            "firestore": os.environ.get("SECUREFLOW_FIRESTORE") == "1",
            "dlp": os.environ.get("SECUREFLOW_DLP") == "1"}
