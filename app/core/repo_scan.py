"""Scan any GitHub repository by link.

scan_repo("https://github.com/owner/name") downloads the repo (zip, no git needed), runs Bandit on
the Python code, and saves the findings to OUT/scans/<owner>__<name>.json. Findings point at
scanned/<owner>__<name>/<path> under the project root, so the normal pipeline can fix them, and
carry extra.github_repo so the PR agent opens the pull request on that repo.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import requests

from app.core.findings import Finding
from app.core.paths import OUT, ROOT

SCANNED = ROOT / "scanned"
SCANS = OUT / "scans"
URL_RE = re.compile(r"github\.com[/:]([\w.-]+)/([\w.-]+?)(?:\.git)?(?:/|$|\?|#)")
SEV_ORDER = {"High": 0, "Medium": 1, "Low": 2}
MAX_FINDINGS = 40


def parse(url: str) -> tuple[str, str]:
    m = URL_RE.search(url.strip() + "/")
    if not m:
        raise ValueError("Paste a GitHub link like https://github.com/owner/repo")
    return m.group(1), m.group(2)


def _download(owner: str, name: str, dest: Path) -> None:
    """Zip download via the GitHub API; falls back to a shallow git clone."""
    try:
        _zip(owner, name, dest)
    except ValueError:
        raise
    except Exception as zip_err:
        if dest.exists():
            shutil.rmtree(dest)
        tok = (os.environ.get("GITHUB_TOKEN") or "").strip()
        auth = f"x-access-token:{tok}@" if tok else ""
        try:
            p = subprocess.run(["git", "clone", "--depth", "1", "-q", f"https://{auth}github.com/{owner}/{name}.git", str(dest)],
                               capture_output=True, text=True, timeout=180, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
        except FileNotFoundError:
            raise ValueError(f"Could not download {owner}/{name}: {zip_err}") from None
        if p.returncode != 0:
            raise ValueError(f"Could not download {owner}/{name}: {zip_err}; git: {p.stderr.strip()[:150]}") from None
        shutil.rmtree(dest / ".git", ignore_errors=True)


def _zip(owner: str, name: str, dest: Path) -> None:
    """Zip download. Tries the codeload link (no API, no token) first, then the API with and without the token."""
    tok = (os.environ.get("GITHUB_TOKEN") or "").strip()
    attempts = [("https://codeload.github.com/%s/%s/zip/HEAD" % (owner, name), {})]
    api = f"https://api.github.com/repos/{owner}/{name}/zipball"
    if tok:
        attempts.append((api, {"Authorization": f"Bearer {tok}", "Accept": "application/vnd.github+json"}))
    attempts.append((api, {"Accept": "application/vnd.github+json"}))
    r, errors = None, []
    for url, headers in attempts:
        try:
            resp = requests.get(url, headers=headers, timeout=120)
        except requests.RequestException as e:
            errors.append(f"{url.split('/')[2]}: {type(e).__name__}")
            continue
        if resp.status_code == 200 and resp.content[:2] == b"PK":
            r = resp
            break
        errors.append(f"{url.split('/')[2]}: HTTP {resp.status_code}")
    if r is None:
        if all("404" in e for e in errors):
            raise ValueError(f"Repo {owner}/{name} not found, or it is private and this app's GitHub login cannot read it.")
        raise RuntimeError("download failed (" + "; ".join(errors) + ")")
    if len(r.content) > 80 * 1024 * 1024:
        raise ValueError("Repo is too large for a live scan (over 80 MB).")
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    with zipfile.ZipFile(io.BytesIO(r.content)) as z:
        for info in z.infolist():
            parts = Path(info.filename).parts[1:]  # drop the "owner-name-sha/" top folder
            if not parts or info.is_dir() or ".." in parts:
                continue
            out = dest.joinpath(*parts)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(z.read(info))


def remote_sha(owner: str, name: str) -> str:
    """Latest commit on the default branch (git ls-remote, falls back to the GitHub API)."""
    tok = (os.environ.get("GITHUB_TOKEN") or "").strip()
    auth = f"x-access-token:{tok}@" if tok else ""
    try:
        p = subprocess.run(["git", "ls-remote", f"https://{auth}github.com/{owner}/{name}.git", "HEAD"],
                           capture_output=True, text=True, timeout=30, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
        if p.returncode == 0 and p.stdout.strip():
            return p.stdout.split()[0]
    except Exception:
        pass
    headers = {"Authorization": f"Bearer {tok}"} if tok else {}
    r = requests.get(f"https://api.github.com/repos/{owner}/{name}/commits/HEAD", headers=headers, timeout=30)
    r.raise_for_status()
    return r.json()["sha"]


def scan_repo(url: str, reason: str = "scanned from a pasted link") -> dict:
    owner, name = parse(url)
    try:
        sha = remote_sha(owner, name)
    except Exception:
        sha = ""
    key = f"{owner}__{name}"
    dest = SCANNED / key
    t0 = time.time()
    _download(owner, name, dest)
    py_files = [p for p in dest.rglob("*.py") if not any(x in p.parts for x in ("tests", "test", ".venv", "venv", "node_modules"))]
    proc = subprocess.run(
        [sys.executable, "-m", "bandit", "-r", str(dest), "-f", "json", "-q",
         "-x", "*/tests/*,*/test/*,*/.venv/*,*/venv/*,*/node_modules/*"],
        capture_output=True, text=True, timeout=300)
    try:
        results = json.loads(proc.stdout or "{}").get("results", [])
    except json.JSONDecodeError:
        results = []
    results.sort(key=lambda r: (SEV_ORDER.get(r.get("issue_severity", "").capitalize(), 3),
                                {"HIGH": 0, "MEDIUM": 1, "LOW": 2}.get(r.get("issue_confidence"), 3)))
    tag = re.sub(r"[^A-Z0-9]", "", name.upper())[:8] or "REPO"
    findings = []
    seen: dict[str, int] = {}
    for i, r in enumerate(results[:MAX_FINDINGS], 1):
        rel = Path(r["filename"]).resolve().relative_to(ROOT)
        # stable ID: same issue keeps the same ID across re-scans, even if line numbers shift
        sig = f"{r['test_id']}|{rel}|{(r.get('code') or '').strip()[:200]}"
        seen[sig] = seen.get(sig, 0) + 1
        if seen[sig] > 1:  # same code twice in one file: keep IDs unique
            sig += f"|{seen[sig]}"
        hid = hashlib.sha1(sig.encode(), usedforsecurity=False).hexdigest()[:5].upper()
        cwe = r.get("issue_cwe", {}).get("id")
        findings.append(Finding(
            finding_id=f"GH-{tag}-{hid}", finding_type="code", scanner="bandit",
            rule_id=f"{r['test_id']}:{r['test_name']}", severity=r.get("issue_severity", "LOW").capitalize(),
            affected_file=str(rel), title=r.get("issue_text", "")[:120],
            description=r.get("issue_text", ""), cwe=f"CWE-{cwe}" if cwe else "", line=r.get("line_number"),
            extra={"github_repo": f"{owner}/{name}", "repo_prefix": f"scanned/{key}/",
                   "repo_path": str(rel.relative_to(Path("scanned") / key)),
                   "confidence": r.get("issue_confidence", "")},
        ).to_dict())
    summary = {"repo": f"{owner}/{name}", "url": f"https://github.com/{owner}/{name}",
               "scanned_at": time.time(), "seconds": round(time.time() - t0, 1),
               "python_files": len(py_files), "total_issues": len(results), "findings": findings,
               "sha": sha, "reason": reason, "last_checked": time.time()}
    old = SCANS / f"{key}.json"
    if old.exists():
        try:
            prev = json.loads(old.read_text(encoding="utf-8"))
            prev_ids = {f["finding_id"] for f in prev.get("findings", [])}
            new_ids = {f["finding_id"] for f in findings}
            summary["changes"] = {"new": len(new_ids - prev_ids), "gone": len(prev_ids - new_ids),
                                  "from_sha": prev.get("sha", "")}
        except (json.JSONDecodeError, KeyError):
            pass
    SCANS.mkdir(parents=True, exist_ok=True)
    (SCANS / f"{key}.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    return summary


def load_scanned() -> list[Finding]:
    out = []
    if SCANS.exists():
        for p in sorted(SCANS.glob("*.json")):
            try:
                for d in json.loads(p.read_text(encoding="utf-8"))["findings"]:
                    if (ROOT / d["affected_file"]).exists():
                        out.append(Finding(**d))
            except (json.JSONDecodeError, KeyError, TypeError):
                continue
    return out


def all_scans() -> list[dict]:
    if not SCANS.exists():
        return []
    scans = []
    for p in SCANS.glob("*.json"):
        try:
            scans.append(json.loads(p.read_text(encoding="utf-8")))
        except json.JSONDecodeError:
            continue
    return sorted(scans, key=lambda s: -s.get("scanned_at", 0))


def touch(scan: dict, **fields) -> None:
    owner, name = scan["repo"].split("/")
    p = SCANS / f"{owner}__{name}.json"
    scan.update(fields)
    p.write_text(json.dumps(scan, indent=1), encoding="utf-8")


def watch_once() -> str:
    """Check the most recent scanned repo for a new commit; re-scan if it changed."""
    scans = all_scans()
    if not scans:
        return "nothing to watch"
    sc = scans[0]
    owner, name = sc["repo"].split("/")
    try:
        sha = remote_sha(owner, name)
    except Exception as e:
        touch(sc, last_checked=time.time(), watch_error=str(e)[:120])
        return "check failed"
    if sc.get("sha") and sha != sc["sha"]:
        scan_repo(sc["url"], reason=f"new commit {sha[:7]} detected, re-scanned automatically")
        return "rescanned"
    touch(sc, last_checked=time.time(), sha=sc.get("sha") or sha, watch_error="")
    return "unchanged"
