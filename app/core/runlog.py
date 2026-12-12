"""Run log: every pipeline event is appended here; the dashboard reads it.

Local: out/runs.json. On Cloud Run set SECUREFLOW_FIRESTORE=1 to also write each run
to the Firestore collection "secureflow_runs".
"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

from app.core.paths import OUT

_LOCK = threading.Lock()
FILE = OUT / "runs.json"


SEED = Path(__file__).resolve().parents[2] / "data" / "demo_runs.json"


def _load() -> list[dict]:
    # Demo backup: with SECUREFLOW_DEMO_SEED=1 and no runs yet, start from real runs recorded on 11 Dec 2026.
    if not FILE.exists() and os.environ.get("SECUREFLOW_DEMO_SEED") == "1" and SEED.exists():
        return json.loads(SEED.read_text(encoding="utf-8"))
    if FILE.exists():
        try:
            return json.loads(FILE.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return []
    return []


def _save(runs: list[dict]) -> None:
    FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(runs, indent=1, default=str), encoding="utf-8")
    tmp.replace(FILE)


def _firestore(run: dict) -> None:
    if os.environ.get("SECUREFLOW_FIRESTORE") != "1":
        return
    try:
        from google.cloud import firestore
        firestore.Client().collection("secureflow_runs").document(run["run_id"]).set(run)
    except Exception as e:  # dashboard storage must never break the pipeline
        print(f"[runlog] firestore write failed: {e}")


def start(run_id: str, finding: dict) -> None:
    with _LOCK:
        runs = [r for r in _load() if r["run_id"] != run_id]
        runs.append({"run_id": run_id, "finding": finding, "started": time.time(), "ended": None,
                     "status": "running", "attempts": [], "events": [], "pr": None})
        _save(runs)


def update(run_id: str, **fields) -> None:
    with _LOCK:
        runs = _load()
        for r in runs:
            if r["run_id"] == run_id:
                r.update(fields)
                if fields.get("status") in ("fixed", "failed"):
                    r["ended"] = time.time()
                if fields.get("status") in ("fixed", "failed") or "review" in fields:
                    _firestore(r)
        _save(runs)


def event(run_id: str, agent: str, text: str, level: str = "info") -> None:
    with _LOCK:
        runs = _load()
        for r in runs:
            if r["run_id"] == run_id:
                r["events"].append({"t": time.time(), "agent": agent, "text": text, "level": level})
        _save(runs)
    print(f"[{agent}] {text}")


def add_attempt(run_id: str, attempt: dict) -> None:
    with _LOCK:
        runs = _load()
        for r in runs:
            if r["run_id"] == run_id:
                r["attempts"].append(attempt)
        _save(runs)


def all_runs() -> list[dict]:
    return _load()
