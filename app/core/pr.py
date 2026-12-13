"""Open a DRAFT pull request with the validated fix, or write a local PR bundle.

Real PR when GITHUB_TOKEN and GITHUB_REPO (owner/name) are set: the repo should be a
copy of this project, so file paths match. Token needs contents + pull requests write
on that one repo only. Without them, writes out/prs/<finding>/ with the diff and PR text.
"""
from __future__ import annotations

import base64
import os
import re
import time

import requests

from app.core.paths import OUT

API = "https://api.github.com"


def _session() -> requests.Session:
    """GitHub calls retry on dropped connections and 5xx (event Wi-Fi drops connections)."""
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
    s = requests.Session()
    retry = Retry(total=5, connect=5, read=5, backoff_factor=1.5, status_forcelist=[500, 502, 503, 504],
                  allowed_methods=None, raise_on_status=False)
    s.mount("https://", HTTPAdapter(max_retries=retry))
    return s


def _h():
    return {"Authorization": f"Bearer {os.environ['GITHUB_TOKEN'].strip()}",
            "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}


def pr_body(finding: dict, triage: str, fix: dict, validation: dict, diff: str) -> str:
    gates = "\n".join(f"- {'✅' if g['ok'] else '❌'} {g['gate']}: {g['detail']}" for g in validation["gates"])
    return f"""## SecureFlow fix for {finding['finding_id']} ({finding['severity']})

**Finding:** {finding['title']}
**Rule:** {finding['rule_id']} {finding.get('cwe') or ''} {finding.get('cve_id') or ''}
**File:** `{finding['affected_file']}`

### Why it is vulnerable
{triage}

### What changed
{fix.get('explanation', '')}

### Validation (passed on attempt {validation['attempt']})
{gates}

### Diff
```diff
{diff[:6000]}
```

Draft opened by SecureFlow. A human must review before merge.
"""


def open_pr(finding: dict, fix: dict, body: str) -> dict:
    branch = f"secureflow/{finding['finding_id'].lower()}-{int(time.time())}"
    title = f"[SecureFlow] {fix.get('summary') or 'Fix ' + finding['finding_id']}"
    token, repo = (os.environ.get("GITHUB_TOKEN") or "").strip(), os.environ.get("GITHUB_REPO")
    extra = finding.get("extra") or {}
    prefix = ""
    if extra.get("github_repo"):  # finding came from a repo scanned by link: PR goes to that repo
        repo, prefix = extra["github_repo"], extra.get("repo_prefix", "")
    error = ""
    if token and repo:
        try:
            return _github_pr(repo, branch, title, body, finding, fix, prefix)
        except requests.RequestException as e:
            msg = getattr(getattr(e, "response", None), "text", "") or str(e)
            error = f"GitHub PR to {repo} failed ({msg[:160]}). Saved as a local review bundle instead."
    d = OUT / "prs" / finding["finding_id"]
    d.mkdir(parents=True, exist_ok=True)
    (d / "PR.md").write_text(f"# {title}\n\nbranch: {branch}\n\n{body}", encoding="utf-8")
    for f in fix.get("files", []):
        p = d / "files" / f["path"]
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(f["content"], encoding="utf-8")
    out = {"mode": "local", "title": title, "branch": branch, "url": str(d / "PR.md")}
    if error:
        out["error"] = error
    return out


def _github_pr(repo: str, branch: str, title: str, body: str, finding: dict, fix: dict, prefix: str) -> dict:
    S = _session()
    r = S.get(f"{API}/repos/{repo}", headers=_h(), timeout=30)
    r.raise_for_status()
    base = r.json()["default_branch"]
    sha = S.get(f"{API}/repos/{repo}/git/ref/heads/{base}", headers=_h(), timeout=30).json()["object"]["sha"]
    S.post(f"{API}/repos/{repo}/git/refs", headers=_h(), timeout=30,
                  json={"ref": f"refs/heads/{branch}", "sha": sha}).raise_for_status()
    for f in fix.get("files", []):
        path = f["path"][len(prefix):] if prefix and f["path"].startswith(prefix) else f["path"]
        cur = S.get(f"{API}/repos/{repo}/contents/{path}", headers=_h(),
                           params={"ref": branch}, timeout=30)
        payload = {"message": f"SecureFlow: fix {finding['finding_id']} in {path}", "branch": branch,
                   "content": base64.b64encode(f["content"].encode()).decode()}
        if cur.status_code == 200:
            payload["sha"] = cur.json()["sha"]
        S.put(f"{API}/repos/{repo}/contents/{path}", headers=_h(), json=payload, timeout=30).raise_for_status()
    pr = S.post(f"{API}/repos/{repo}/pulls", headers=_h(), timeout=30,
                       json={"title": title, "head": branch, "base": base, "body": body, "draft": True})
    pr.raise_for_status()
    return {"mode": "github", "title": title, "branch": branch, "url": pr.json()["html_url"], "repo": repo}


def retry_from_bundle(finding: dict) -> dict:
    """Open the GitHub PR again from a saved local bundle (no new Gemini calls)."""
    d = OUT / "prs" / finding["finding_id"]
    text = (d / "PR.md").read_text(encoding="utf-8")
    title = text.split("\n", 1)[0].lstrip("# ").strip()
    body = text.split("\n\n", 2)[2] if text.count("\n\n") >= 2 else text
    files = [{"path": str(p.relative_to(d / "files")), "content": p.read_text(encoding="utf-8")}
             for p in (d / "files").rglob("*") if p.is_file()]
    fix = {"files": files, "summary": title.replace("[SecureFlow] ", "", 1)}
    return open_pr(finding, fix, body)


PR_URL_RE = re.compile(r"github\.com/([\w.-]+)/([\w.-]+)/pull/(\d+)")


def pr_state(url: str) -> dict | None:
    """Live state of a GitHub PR: open / closed, and whether it was merged (acceptance rate)."""
    m = PR_URL_RE.search(url or "")
    if not m:
        return None
    owner, repo, num = m.groups()
    headers = {"Accept": "application/vnd.github+json"}
    if (os.environ.get("GITHUB_TOKEN") or "").strip():
        headers["Authorization"] = f"Bearer {os.environ['GITHUB_TOKEN'].strip()}"
    r = _session().get(f"{API}/repos/{owner}/{repo}/pulls/{num}", headers=headers, timeout=20)
    r.raise_for_status()
    d = r.json()
    return {"state": d.get("state"), "merged": bool(d.get("merged")), "merged_at": d.get("merged_at"),
            "draft": bool(d.get("draft")), "checked_at": time.time()}
