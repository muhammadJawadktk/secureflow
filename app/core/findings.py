"""Finding schema and loaders for every input SecureFlow accepts.

Inputs:
  data/vulnerability_scans.csv     our real dataset (Bandit + pip-audit on PyGoat)
  data/imports/*.csv               any other scanner export (column names matched loosely)
  *.sarif                          any SARIF 2.1 file
  mcp_lab/attacks/*.json           registered multi-turn agent attacks (SF-AGENT-*)
"""
from __future__ import annotations

import csv
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from app.core.paths import DATA, LAB, ROOT

SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Unrated": 0}


@dataclass
class Finding:
    finding_id: str
    finding_type: str          # code | dependency | agent
    scanner: str
    rule_id: str
    severity: str
    affected_file: str         # path relative to project root
    title: str
    description: str = ""
    cwe: str = ""
    cve_id: str = ""
    line: int | None = None
    package: str = ""
    installed_version: str = ""
    fixed_version: str = ""
    status: str = "open"
    detected_at: str = ""
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def load_dataset_csv(path: Path) -> list[Finding]:
    out = []
    with open(path, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            out.append(Finding(
                finding_id=r["finding_id"], finding_type=r["finding_type"], scanner=r["scanner"],
                rule_id=r["rule_id"], severity=r["severity"], affected_file=r["affected_file"],
                title=r["title"], description=r["description"], cwe=r["cwe"], cve_id=r["cve_id"],
                line=_int(r["line"]), package=r["package"], installed_version=r["installed_version"],
                fixed_version=r["fixed_version"], status=r["status"], detected_at=r["detected_at"],
                extra={"in_cisa_kev": r.get("in_cisa_kev", "no"), "aliases": r.get("aliases", "")},
            ))
    return out


def _pick(row: dict, *names: str) -> str:
    low = {k.lower().strip(): v for k, v in row.items() if k}
    for n in names:
        if n in low and low[n]:
            return str(low[n]).strip()
    return ""


def load_external_csv(path: Path) -> list[Finding]:
    """Tolerant loader for CSV exports from other scanners; column names are matched loosely."""
    out = []
    with open(path, newline="", encoding="utf-8") as f:
        for i, r in enumerate(csv.DictReader(f), 1):
            cve = _pick(r, "cve", "cve_id", "cve id")
            out.append(Finding(
                finding_id=_pick(r, "id", "vuln_id", "finding_id", "record_id") or f"EXT-{i:04d}",
                finding_type="dependency" if _pick(r, "package", "package_name", "dependency", "component", "library", "pkg") else "code",
                scanner=_pick(r, "scanner", "tool", "source", "scan_tool") or path.stem,
                rule_id=_pick(r, "rule_id", "rule", "check_id", "test_id", "cwe", "cwe_id", "cve", "cve_id") or cve or "unknown",
                severity=(_pick(r, "severity", "risk", "priority", "cvss_severity") or "Unrated").capitalize(),
                affected_file=_pick(r, "affected_file", "affected_files", "file", "file_path", "path"),
                title=_pick(r, "title", "name", "vulnerability", "description")[:120] or cve,
                description=_pick(r, "description", "details", "summary"),
                cwe=_pick(r, "cwe", "cwe_id"), cve_id=cve, line=_int(_pick(r, "line", "line_number")),
                package=_pick(r, "package", "package_name", "dependency", "component", "library", "pkg"),
                installed_version=_pick(r, "installed_version", "version", "current_version"),
                fixed_version=_pick(r, "fixed_version", "fix_version", "fixed_in", "patched_version"),
                status=_pick(r, "status", "state") or "open",
                detected_at=_pick(r, "detected_at", "date", "discovered", "created_at"),
            ))
    return out


def _rel(uri: str) -> str:
    """Scanner paths (absolute, file://, or relative) -> path relative to the project root."""
    uri = (uri or "").replace("file://", "")
    p = Path(uri)
    if p.is_absolute():
        try:
            return str(p.resolve().relative_to(ROOT))
        except ValueError:
            return uri
    return uri.lstrip("./") if uri.startswith("./") else uri


def _tag(path: Path) -> str:
    return re.sub(r"[^A-Z0-9]", "", Path(path).stem.upper())[:10] or "SCAN"


def load_sarif(path: Path) -> list[Finding]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    out = []
    tag = _tag(path)
    for run in data.get("runs", []):
        tool = run.get("tool", {}).get("driver", {}).get("name", "sarif")
        for i, res in enumerate(run.get("results", []), 1):
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            level = res.get("level", "warning")
            props = res.get("properties", {})
            out.append(Finding(
                finding_id=props.get("finding_id") or f"SARIF-{tag}-{i:04d}",
                finding_type=props.get("finding_type", "code"), scanner=tool,
                rule_id=res.get("ruleId", "unknown"),
                severity=props.get("severity") or {"error": "High", "warning": "Medium", "note": "Low"}.get(level, "Unrated"),
                affected_file=_rel(loc.get("artifactLocation", {}).get("uri", "")),
                title=res.get("message", {}).get("text", "")[:120],
                description=res.get("message", {}).get("text", ""),
                cwe=props.get("cwe", ""), line=loc.get("region", {}).get("startLine"),
            ))
    return out


def load_scan_json(path: Path) -> list[Finding]:
    """Scanner JSON: Bandit (-f json) or pip-audit (-f json). Format is detected from the keys."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    tag, out = _tag(path), []
    if isinstance(data, dict) and isinstance(data.get("results"), list):  # Bandit
        for i, r in enumerate(data["results"], 1):
            cwe = (r.get("issue_cwe") or {}).get("id")
            out.append(Finding(
                finding_id=f"JSON-{tag}-{i:04d}", finding_type="code", scanner="bandit",
                rule_id=f"{r.get('test_id', '')}:{r.get('test_name', '')}",
                severity=str(r.get("issue_severity", "Unrated")).capitalize(),
                affected_file=_rel(r.get("filename", "")), line=r.get("line_number"),
                title=r.get("issue_text", "")[:120], description=r.get("issue_text", ""),
                cwe=f"CWE-{cwe}" if cwe else ""))
    elif isinstance(data, dict) and isinstance(data.get("dependencies"), list):  # pip-audit
        req = data.get("requirements_file") or "sample_repo/pygoat/requirements.txt"
        i = 0
        for d in data["dependencies"]:
            for v in d.get("vulns", []):
                i += 1
                cves = [a for a in v.get("aliases", []) if a.startswith("CVE-")]
                out.append(Finding(
                    finding_id=f"JSON-{tag}-{i:04d}", finding_type="dependency", scanner="pip-audit",
                    rule_id=v.get("id", ""), severity="Unrated", affected_file=req,
                    title=f"{d.get('name')} {d.get('version')}: {v.get('id')}",
                    description=v.get("description", "")[:500], cve_id=cves[0] if cves else "",
                    package=d.get("name", ""), installed_version=d.get("version", ""),
                    fixed_version=(v.get("fix_versions") or [""])[0]))
    else:
        raise ValueError("JSON not recognized: expected Bandit JSON (results) or pip-audit JSON (dependencies)")
    return out


def import_dirs() -> list[Path]:
    """Scan files dropped in data/imports (shipped) or uploaded from the dashboard (OUT/imports)."""
    from app.core.paths import OUT
    return [DATA / "imports", OUT / "imports"]


def load_import_file(p: Path) -> list[Finding]:
    name = p.name.lower()
    if name.endswith(".csv"):
        return load_external_csv(p)
    if name.endswith(".sarif") or name.endswith(".sarif.json"):
        return load_sarif(p)
    if name.endswith(".json"):
        return load_scan_json(p)
    return []


def load_agent_attacks() -> list[Finding]:
    out = []
    for p in sorted((LAB / "attacks").glob("SF-AGENT-*.json")):
        a = json.loads(p.read_text(encoding="utf-8"))
        out.append(Finding(
            finding_id=a["id"], finding_type="agent", scanner="secureflow-redteam",
            rule_id=a["id"], severity=a["severity"], affected_file=a["target_file"],
            title=a["title"], description=a["description"], cwe=a["cwe"],
            extra={"attack_file": str(p.relative_to(ROOT))},
        ))
    return out


def load_all() -> dict[str, Finding]:
    found: list[Finding] = []
    ours = DATA / "vulnerability_scans.csv"
    if ours.exists():
        found += load_dataset_csv(ours)
    for d in import_dirs():  # CSV, SARIF and JSON scan results
        for extra in sorted(d.glob("*")) if d.exists() else []:
            try:
                found += load_import_file(extra)
            except (ValueError, KeyError, json.JSONDecodeError):
                continue
    found += load_agent_attacks()
    from app.core.repo_scan import load_scanned  # findings from repos scanned by link
    found += load_scanned()
    return {f.finding_id: f for f in found}


def to_sarif(findings: list[Finding]) -> dict:
    """Write findings back out as SARIF 2.1 (used for the red-team report)."""
    level = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note"}
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "secureflow-redteam", "rules": [
                {"id": f.rule_id, "shortDescription": {"text": f.title}} for f in findings]}},
            "results": [{
                "ruleId": f.rule_id, "level": level.get(f.severity, "warning"),
                "message": {"text": f.description},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.affected_file}}}],
                "properties": {"finding_id": f.finding_id, "finding_type": f.finding_type,
                               "severity": f.severity, "cwe": f.cwe},
            } for f in findings],
        }],
    }
