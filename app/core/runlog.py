"""Run log: every pipeline event is appended here; the dashboard reads it.

Local: out/runs.json. With SECUREFLOW_FIRESTORE=1 each run is also written to the Firestore
collection "secureflow_runs", and runs written by other server instances are read back
(needed on Vercel and Cloud Run, where several instances can serve the same dashboard).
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
        return [r for r in json.loads(SEED.read_text(encoding="utf-8")) if r.get("status") == "fixed"]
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


_FS = None
_last_pull = 0.0
_down_until = 0.0  # after an error, skip Firestore for a while so the dashboard stays fast
PULL_EVERY = 8  # seconds between reads of runs written by other instances


def _fs_on() -> bool:
    return os.environ.get("SECUREFLOW_FIRESTORE") == "1" and time.time() > _down_until


def _fs_error(what: str, e: Exception) -> None:
    global _down_until
    _down_until = time.time() + 300
    print(f"[runlog] firestore {what} failed, pausing it for 5 minutes: {e}")


def _col():
    global _FS
    if _FS is None:
        from google.cloud import firestore
        _FS = firestore.Client()
    return _FS.collection("secureflow_runs")


def _firestore(run: dict) -> None:
    if not _fs_on():
        return
    try:
        _col().document(run["run_id"]).set(json.loads(json.dumps(run, default=str)), retry=None, timeout=5)
    except Exception as e:  # dashboard storage must never break the pipeline
        _fs_error("write", e)


def _pull() -> None:
    """Merge in runs that other instances wrote to Firestore (newer copy wins)."""
    global _last_pull
    if not _fs_on() or time.time() - _last_pull < PULL_EVERY:
        return
    _last_pull = time.time()
    try:
        remote = [d.to_dict() for d in _col().stream(retry=None, timeout=5)]
    except Exception as e:
        _fs_error("read", e)
        return
    with _LOCK:
        runs = _load()
        by_id = {r["run_id"]: i for i, r in enumerate(runs)}
        changed = False
        for r in remote:
            if not r or "run_id" not in r:
                continue
            i = by_id.get(r["run_id"])
            if i is None:
                runs.append(r)
                changed = True
            elif len(r.get("events") or []) > len(runs[i].get("events") or []):
                runs[i] = r
                changed = True
        if changed:
            _save(runs)


def start(run_id: str, finding: dict) -> None:
    with _LOCK:
        runs = [r for r in _load() if r["run_id"] != run_id]
        runs.append({"run_id": run_id, "finding": finding, "started": time.time(), "ended": None,
                     "status": "running", "attempts": [], "events": [], "pr": None})
        _save(runs)
        _firestore(runs[-1])


def update(run_id: str, **fields) -> None:
    with _LOCK:
        runs = _load()
        for r in runs:
            if r["run_id"] == run_id:
                r.update(fields)
                if fields.get("status") in ("fixed", "failed"):
                    r["ended"] = time.time()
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
    _pull()
    return _load()
