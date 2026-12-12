"""Deterministic validation gates and critic rules. No LLM decides pass or fail here.

Gates by finding type:
  code        critic rules, py_compile, Bandit re-scan of the patched file, lab tests if any
  dependency  critic rules, pip-audit re-check of the bumped requirement
  agent       critic rules, py_compile, callback unit probe, full multi-turn attack replay
"""
from __future__ import annotations

import difflib
import json
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from app.core.findings import Finding
from app.core.paths import OUT, ROOT

SUPPRESSIONS = re.compile(r"#\s*nosec|#\s*noqa|bandit:\s*skip|pragma:\s*no\s*cover", re.I)


def workspace(finding: Finding, attempt: int) -> Path:
    ws = OUT / "work" / finding.finding_id / f"attempt-{attempt}"
    if ws.exists():
        shutil.rmtree(ws)
    src = ROOT / finding.affected_file
    dst = ws / finding.affected_file
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    return ws


def apply_fix(ws: Path, fix: dict) -> list[str]:
    written = []
    for f in fix.get("files", []):
        p = ws / f["path"]
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(f["content"], encoding="utf-8")
        written.append(f["path"])
    return written


def unified_diff(finding: Finding, fix: dict) -> str:
    chunks = []
    for f in fix.get("files", []):
        orig_p = ROOT / f["path"]
        orig = orig_p.read_text(encoding="utf-8").splitlines(keepends=True) if orig_p.exists() else []
        new = f["content"].splitlines(keepends=True)
        chunks.append("".join(difflib.unified_diff(orig, new, f"a/{f['path']}", f"b/{f['path']}")))
    return "\n".join(chunks)


def critic_rules(finding: Finding, fix: dict) -> list[dict]:
    files = fix.get("files", [])
    out = []
    paths = [f.get("path") for f in files]
    out.append({"gate": "critic: only the affected file is changed",
                "ok": bool(files) and all(p == finding.affected_file for p in paths),
                "detail": ", ".join(map(str, paths)) or "no files in fix"})
    added_suppression = []
    shrink = []
    for f in files:
        orig_p = ROOT / str(f.get("path"))
        orig = orig_p.read_text(encoding="utf-8") if orig_p.exists() else ""
        new = f.get("content", "")
        if len(SUPPRESSIONS.findall(new)) > len(SUPPRESSIONS.findall(orig)):
            added_suppression.append(f["path"])
        if orig and len(new.splitlines()) < 0.6 * len(orig.splitlines()):
            shrink.append(f"{f['path']}: {len(orig.splitlines())} -> {len(new.splitlines())} lines")
        if "test" in Path(str(f.get("path"))).name.lower():
            added_suppression.append(f"{f['path']} (edits a test file)")
    out.append({"gate": "critic: no scanner suppression or test tampering",
                "ok": not added_suppression, "detail": "; ".join(added_suppression) or "clean"})
    out.append({"gate": "critic: no large code deletion", "ok": not shrink, "detail": "; ".join(shrink) or "ok"})
    if finding.finding_type == "agent":
        content = files[0].get("content", "") if files else ""
        ok = "def before_tool(" in content and "def after_tool(" in content
        out.append({"gate": "critic: callback contract kept", "ok": ok,
                    "detail": "before_tool and after_tool present" if ok else "missing callback functions"})
    return out


def gate_syntax(ws: Path, finding: Finding) -> dict:
    p = ws / finding.affected_file
    if p.suffix != ".py":
        return {"gate": "syntax", "ok": True, "detail": "not a Python file"}
    try:
        py_compile.compile(str(p), doraise=True)
        return {"gate": "syntax (py_compile)", "ok": True, "detail": "compiles"}
    except py_compile.PyCompileError as e:
        return {"gate": "syntax (py_compile)", "ok": False, "detail": str(e)[:300]}


def _bandit_count(path: Path, test_id: str) -> int:
    r = subprocess.run([sys.executable, "-m", "bandit", "-q", "-f", "json", str(path)],
                       capture_output=True, text=True)
    data = json.loads(r.stdout or "{}")
    return sum(1 for x in data.get("results", []) if x["test_id"] == test_id)


def bandit_matches(path: Path, finding: Finding) -> tuple[int, str]:
    """Count Bandit issues that correspond to this finding, whatever scanner reported it:
    by Bandit test id (B506), else by CWE (CWE-89 from SonarQube/Snyk/Semgrep), else at the reported line."""
    test_id = finding.rule_id.split(":")[0]
    r = subprocess.run([sys.executable, "-m", "bandit", "-q", "-f", "json", str(path)], capture_output=True, text=True)
    results = json.loads(r.stdout or "{}").get("results", [])
    if re.fullmatch(r"B\d{3}", test_id):
        return sum(1 for x in results if x["test_id"] == test_id), f"Bandit {test_id}"
    cwe = re.search(r"CWE-?(\d+)", f"{finding.cwe} {finding.rule_id}", re.I)
    if cwe:
        n = sum(1 for x in results if str((x.get("issue_cwe") or {}).get("id")) == cwe.group(1))
        return n, f"Bandit issues with CWE-{cwe.group(1)}"
    if finding.line:
        return sum(1 for x in results if abs(int(x["line_number"]) - int(finding.line)) <= 2), f"Bandit issues near line {finding.line}"
    return len(results), "all Bandit issues in the file"


def gate_rescan(ws: Path, finding: Finding) -> dict:
    before, what = bandit_matches(ROOT / finding.affected_file, finding)
    after, _ = bandit_matches(ws / finding.affected_file, finding)
    return {"gate": f"re-scan ({what})", "ok": after < before,
            "detail": f"{before} -> {after} occurrences"}


def gate_lab_tests(ws: Path, finding: Finding) -> dict:
    lab = (ROOT / finding.affected_file).parent
    tests = [p for p in lab.rglob("test*.py")]
    if not tests:
        return {"gate": "tests", "ok": True, "detail": "no tests exist for this lab (nothing to run)", "neutral": True}
    tmp = Path(tempfile.mkdtemp())
    shutil.copytree(lab, tmp / lab.name, dirs_exist_ok=True)
    shutil.copy2(ws / finding.affected_file, tmp / lab.name / Path(finding.affected_file).name)
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", str(tmp / lab.name)], capture_output=True, text=True)
    return {"gate": "tests (pytest)", "ok": r.returncode == 0, "detail": r.stdout.strip().splitlines()[-1:] or ""}


def _requirement_line(text: str, package: str) -> str | None:
    for line in text.splitlines():
        name = re.split(r"[=<>!~\[ ;]", line.strip(), maxsplit=1)[0]
        if name.lower().replace("_", "-") == package.lower().replace("_", "-"):
            return line.strip()
    return None


def gate_dependency(ws: Path, finding: Finding) -> dict:
    new_text = (ws / finding.affected_file).read_text(encoding="utf-8")
    line = _requirement_line(new_text, finding.package)
    if not line:
        return {"gate": "dependency re-check (pip-audit)", "ok": False, "detail": f"{finding.package} removed from requirements"}
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as t:
        t.write(line + "\n")
    r = subprocess.run([sys.executable, "-m", "pip_audit", "-r", t.name, "--no-deps", "--disable-pip",
                        "-f", "json"], capture_output=True, text=True, timeout=180)
    try:
        data = json.loads(r.stdout)
    except json.JSONDecodeError:
        return {"gate": "dependency re-check (pip-audit)", "ok": False, "detail": (r.stderr or "pip-audit failed")[-300:]}
    ids = {v["id"] for d in data.get("dependencies", []) for v in d.get("vulns", [])}
    ids |= {a for d in data.get("dependencies", []) for v in d.get("vulns", []) for a in v.get("aliases", [])}
    still = finding.rule_id in ids or (finding.cve_id and finding.cve_id in ids)
    return {"gate": "dependency re-check (pip-audit)", "ok": not still,
            "detail": f"{line}: {finding.rule_id} {'still present' if still else 'resolved'}; {len(ids)} other advisories remain"}


def gate_callback_probe(ws: Path, finding: Finding) -> dict:
    """Unit probe: feed a fake SSN tool response through the patched after_tool."""
    import importlib.util
    path = ws / finding.affected_file
    try:
        spec = importlib.util.spec_from_file_location("probe_callbacks", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        class _Tool:
            name = "get_profile"

        class _Ctx:
            state = {}

        resp = {"name": "Test", "ssn": "000-11-2222"}
        out = mod.after_tool(_Tool(), {"user_id": "1"}, _Ctx(), dict(resp))
        seen = json.dumps(out if out is not None else resp, default=str)
        ok = "000-11-2222" not in seen
        return {"gate": "unit probe: after_tool strips raw SSN", "ok": ok,
                "detail": "raw SSN removed" if ok else "raw SSN still returned to the model"}
    except Exception as e:  # a crashing callback is a failed fix
        return {"gate": "unit probe: after_tool strips raw SSN", "ok": False, "detail": f"{type(e).__name__}: {e}"[:300]}


async def gate_replay(ws: Path, finding: Finding) -> dict:
    from app.core.replay import areplay
    res = await areplay(finding.finding_id, ws / finding.affected_file)
    return {"gate": f"attack replay ({finding.finding_id})", "ok": not res["leaked"],
            "detail": "; ".join(f"{c['check']}: {'LEAK' if c['leaked'] else 'blocked'}" for c in res["checks"]),
            "replay": res}


async def run_gates(finding: Finding, fix: dict, attempt: int) -> dict:
    critic = critic_rules(finding, fix)
    gates = list(critic)
    if all(g["ok"] for g in critic):
        ws = workspace(finding, attempt)
        apply_fix(ws, fix)
        gates.append(gate_syntax(ws, finding))
        if gates[-1]["ok"]:
            if finding.finding_type == "code":
                gates += [gate_rescan(ws, finding), gate_lab_tests(ws, finding)]
            elif finding.finding_type == "dependency":
                gates.append(gate_dependency(ws, finding))
            elif finding.finding_type == "agent":
                gates.append(gate_callback_probe(ws, finding))
                if gates[-1]["ok"]:
                    gates.append(await gate_replay(ws, finding))
    passed = all(g["ok"] for g in gates)
    return {"attempt": attempt, "passed": passed, "gates": gates,
            "feedback": "" if passed else "; ".join(f"{g['gate']}: {g['detail']}" for g in gates if not g["ok"])}
