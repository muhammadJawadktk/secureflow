"""Dashboard routes mounted on the ADK FastAPI app.

GET  /dashboard          the dashboard page
GET  /api/runs           every pipeline run with events, attempts, gates, PR
GET  /api/findings       backlog summary by type and severity
POST /api/run/{id}       start the pipeline on a finding in the background
POST /api/scan-repo      download a GitHub repo by link, run Bandit, list its findings
GET  /api/scans          repos scanned so far with their findings
"""
from __future__ import annotations

import asyncio
import os
import re
from collections import Counter
from pathlib import Path

import time

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from fastapi.responses import HTMLResponse

from app.core import runlog
from app.core.findings import load_all
from app.core.paths import ROOT

router = APIRouter()
PAGE = Path(__file__).parent / "static" / "dashboard.html"
_tasks: set[asyncio.Task] = set()
# On Vercel a function may be frozen once its response is sent, so the request that
# starts a run stays open until the run ends (Vercel allows up to 300 s).
ON_VERCEL = bool(os.environ.get("VERCEL"))


async def _hold(t: asyncio.Task) -> None:
    if not ON_VERCEL:
        return
    try:
        await asyncio.wait_for(asyncio.shield(t), 285)
    except (asyncio.TimeoutError, asyncio.CancelledError, Exception):
        pass
_running: dict[str, asyncio.Task] = {}  # finding_id (or __demo__) -> task, for the Stop buttons
# Manual baseline for comparison: GitHub's Copilot Autofix beta data, median 1.5 h per alert fixed by hand.
MANUAL_BASELINE_MIN = 90
DEMO = ["SF-0018", "SF-0043", "SF-0101", "SF-0363", "SF-AGENT-001", "SF-AGENT-002"]


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard() -> str:
    return PAGE.read_text(encoding="utf-8")


@router.get("/api/runs")
def runs() -> list[dict]:
    return runlog.all_runs()


@router.get("/api/findings")
def findings() -> dict:
    allf = load_all()
    fixed = {r["finding"]["finding_id"] for r in runlog.all_runs() if r.get("status") == "fixed"}
    open_ = [f for fid, f in allf.items() if fid not in fixed]
    return {
        "total": len(allf), "fixed": len(fixed),
        "open_by_severity": Counter(f.severity for f in open_),
        "open_by_type": Counter(f.finding_type for f in open_),
        "manual_baseline_min": MANUAL_BASELINE_MIN,
        "demo": DEMO,
        "demo_info": {fid: {"title": allf[fid].title, "type": allf[fid].finding_type,
                            "severity": allf[fid].severity, "cwe": allf[fid].cwe}
                      for fid in DEMO if fid in allf},
        "ids": sorted(allf),
        "trend": _trend(len(allf)),
    }


def _trend(total: int) -> list[dict]:
    """Backlog over time: open findings after each first successful fix (plus MTTR so far)."""
    first_fix: dict[str, dict] = {}
    for r in runlog.all_runs():
        if r.get("status") == "fixed" and r.get("ended"):
            fid = r["finding"]["finding_id"]
            if fid not in first_fix or r["ended"] < first_fix[fid]["ended"]:
                first_fix[fid] = r
    points, durs = [], []
    pts = sorted(first_fix.values(), key=lambda r: r["ended"])
    start_open = total  # total includes the fixed ones, so before any fix all were open
    for i, r in enumerate(pts, 1):
        durs.append(r["ended"] - r["started"])
        points.append({"t": r["ended"], "open": start_open - i, "finding": r["finding"]["finding_id"],
                       "mttr_s": round(sum(durs) / len(durs), 1)})
    first_t = (pts[0]["started"] if pts else None)
    return ([{"t": first_t, "open": start_open, "finding": None, "mttr_s": None}] if first_t else []) + points


class ScanFile(BaseModel):
    filename: str
    content: str


@router.post("/api/import")
def import_scan(body: ScanFile) -> dict:
    """Upload scanner output (SARIF, Bandit/pip-audit JSON, or CSV); findings join the backlog."""
    from app.core.findings import import_dirs, load_import_file
    from app.core.paths import OUT
    name = re.sub(r"[^A-Za-z0-9._-]", "_", Path(body.filename).name)[:80] or "scan.json"
    if not name.lower().endswith((".sarif", ".json", ".csv")):
        raise HTTPException(400, "upload a .sarif, .json or .csv scanner report")
    if len(body.content) > 5_000_000:
        raise HTTPException(400, "file too large (5 MB max)")
    dest = OUT / "imports" / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(body.content, encoding="utf-8")
    try:
        found = load_import_file(dest)
    except Exception as e:
        dest.unlink(missing_ok=True)
        raise HTTPException(400, f"could not read this report: {str(e)[:200]}")
    if not found:
        dest.unlink(missing_ok=True)
        raise HTTPException(400, "no findings in this report")
    return _import_summary(dest, found)


def _import_summary(path: Path, found: list) -> dict:
    from app.core.findings import SEVERITY_RANK
    found = sorted(found, key=lambda f: -SEVERITY_RANK.get(f.severity, 0))
    return {"file": path.name, "count": len(found),
            "scanners": sorted({f.scanner for f in found}),
            "findings": [{"finding_id": f.finding_id, "title": f.title, "severity": f.severity,
                          "rule_id": f.rule_id, "affected_file": f.affected_file, "line": f.line,
                          "fixable": (ROOT / f.affected_file).exists() if f.affected_file else False}
                         for f in found[:40]]}


@router.get("/api/imports")
def imports() -> list[dict]:
    from app.core.findings import import_dirs, load_import_file
    out = []
    for d in import_dirs():
        for p in sorted(d.glob("*")) if d.exists() else []:
            try:
                found = load_import_file(p)
            except Exception:
                continue
            if found:
                out.append(_import_summary(p, found))
    return out


class RepoLink(BaseModel):
    url: str


WATCH_EVERY = 30  # seconds between checks for a new commit on the watched repo
_watcher: asyncio.Task | None = None


async def _watch_loop() -> None:
    from app.core import repo_scan
    while True:
        await asyncio.sleep(WATCH_EVERY)
        try:
            await asyncio.to_thread(repo_scan.watch_once)
        except Exception:
            pass


def _ensure_watcher() -> None:
    global _watcher
    if _watcher is None or _watcher.done():
        _watcher = asyncio.create_task(_watch_loop())


@router.post("/api/scan-repo")
async def scan_repo(body: RepoLink) -> dict:
    from app.core import repo_scan
    _ensure_watcher()
    try:
        return await asyncio.to_thread(repo_scan.scan_repo, body.url)
    except ValueError as e:
        raise HTTPException(400, str(e))
    except Exception as e:  # network, zip, scanner
        raise HTTPException(502, f"Scan failed: {str(e)[:200]}")


@router.get("/api/scans")
async def scans() -> list[dict]:
    from app.core import repo_scan
    out = repo_scan.all_scans()
    if out:
        _ensure_watcher()
    return [dict(s, watch_every=WATCH_EVERY) for s in out]


class Review(BaseModel):
    decision: str  # "approved" | "changes_requested"
    note: str = ""
    reviewer: str = "Security reviewer"


@router.post("/api/review/{run_id}")
def review(run_id: str, body: Review) -> dict:
    """Human-in-the-loop: a person approves the draft fix or asks for changes."""
    if body.decision not in ("approved", "changes_requested"):
        raise HTTPException(400, "decision must be approved or changes_requested")
    run = next((r for r in runlog.all_runs() if r["run_id"] == run_id), None)
    if not run:
        raise HTTPException(404, f"unknown run {run_id}")
    if run.get("status") != "fixed":
        raise HTTPException(400, "only a fix that passed every check can be reviewed")
    rv = {"decision": body.decision, "note": body.note[:500], "reviewer": body.reviewer[:80], "t": time.time()}
    runlog.update(run_id, review=rv)
    runlog.event(run_id, "human_reviewer", f"{body.reviewer}: {body.decision.replace('_', ' ')}"
                 + (f" ({body.note[:120]})" if body.note else ""), "good" if body.decision == "approved" else "warn")
    return rv


@router.post("/api/run-demo")
async def run_demo() -> dict:
    """Run the demo set one finding at a time (keeps Gemini rate limits happy)."""
    from app.run import run_finding

    async def seq() -> None:
        for fid in DEMO:
            await run_finding(fid)

    t = asyncio.create_task(seq())
    _track("__demo__", t)
    await _hold(t)
    return {"started": DEMO}


@router.post("/api/run/{finding_id}")
async def start(finding_id: str) -> dict:
    if finding_id not in load_all():
        raise HTTPException(404, f"unknown finding {finding_id}")
    from app.run import run_finding
    t = asyncio.create_task(run_finding(finding_id))
    _track(finding_id, t)
    await _hold(t)
    return {"started": finding_id}


def _track(key: str, t: asyncio.Task) -> None:
    _tasks.add(t)
    _running[key] = t
    t.add_done_callback(lambda _t: (_tasks.discard(_t), _running.pop(key, None) if _running.get(key) is _t else None))


def _mark_stopped(finding_id: str | None) -> int:
    n = 0
    for r in runlog.all_runs():
        if r.get("status") == "running" and (finding_id is None or r["finding"]["finding_id"] == finding_id):
            runlog.update(r["run_id"], status="stopped", reason="Stopped by a person from the dashboard.")
            n += 1
    return n


@router.post("/api/stop/{finding_id}")
async def stop(finding_id: str) -> dict:
    """Stop a running fix. The run is kept in history as stopped."""
    t = _running.get(finding_id)
    if t and not t.done():
        t.cancel()
    await asyncio.sleep(0.3)
    return {"stopped": _mark_stopped(finding_id)}


@router.post("/api/run-scan")
async def run_scan() -> dict:
    """Fix every open finding from the most recently scanned repo, one after another."""
    from app.core import repo_scan
    from app.run import run_finding
    scans_ = repo_scan.all_scans()
    if not scans_:
        raise HTTPException(400, "scan a GitHub repo first")
    done = {r["finding"]["finding_id"] for r in runlog.all_runs() if r.get("status") in ("fixed", "running")}
    todo = list(dict.fromkeys(f["finding_id"] for f in scans_[0]["findings"] if f["finding_id"] not in done))
    if not todo:
        return {"started": [], "repo": scans_[0]["repo"]}

    async def seq() -> None:
        for fid in todo:
            await run_finding(fid)

    t = asyncio.create_task(seq())
    _track("__scan__", t)
    await _hold(t)
    return {"started": todo, "repo": scans_[0]["repo"]}


@router.post("/api/retry-pr/{run_id}")
async def retry_pr(run_id: str) -> dict:
    """Push a fix that was saved locally (e.g. GitHub connection dropped) as a GitHub draft PR."""
    from app.core.pr import retry_from_bundle
    run = next((r for r in runlog.all_runs() if r["run_id"] == run_id), None)
    if not run or run.get("status") != "fixed":
        raise HTTPException(400, "only a fix that passed every check can be sent to GitHub")
    try:
        pr = await asyncio.to_thread(retry_from_bundle, run["finding"])
    except FileNotFoundError:
        raise HTTPException(404, "the saved review bundle for this fix was not found")
    runlog.update(run_id, pr=pr)
    runlog.event(run_id, "pr_agent", f"Retried GitHub PR: {pr.get('url') if pr.get('mode') == 'github' else pr.get('error', 'saved locally')}",
                 "good" if pr.get("mode") == "github" else "warn")
    return pr


_PR_CHECKED: dict[str, float] = {}


@router.post("/api/pr-status")
async def pr_status() -> dict:
    """Ask GitHub whether each SecureFlow PR was merged or closed (at most once a minute per PR).
    A merged PR counts as an accepted fix, a closed unmerged PR as a rejected one."""
    from app.core.pr import pr_state
    checked = 0
    for r in runlog.all_runs():
        pr = r.get("pr") or {}
        url = pr.get("url", "")
        if pr.get("mode") != "github" or not url.startswith("http"):
            continue
        if pr.get("merged") or time.time() - _PR_CHECKED.get(url, 0) < 60:
            continue
        _PR_CHECKED[url] = time.time()
        try:
            st = await asyncio.to_thread(pr_state, url)
        except Exception:
            continue
        if st:
            checked += 1
            if (st["merged"], st["state"]) != (pr.get("merged"), pr.get("state")):
                runlog.update(r["run_id"], pr={**pr, **st})
                if st["merged"]:
                    runlog.event(r["run_id"], "human_reviewer", "PR merged on GitHub: fix accepted", "good")
                elif st["state"] == "closed":
                    runlog.event(r["run_id"], "human_reviewer", "PR closed on GitHub without merge", "warn")
    return {"checked": checked}


@router.post("/api/stop-all")
async def stop_all() -> dict:
    for t in list(_running.values()):
        if not t.done():
            t.cancel()
    await asyncio.sleep(0.3)
    return {"stopped": _mark_stopped(None)}
