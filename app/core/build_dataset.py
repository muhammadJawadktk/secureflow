"""Build SecureFlow's real vulnerability dataset from real scanner output.

Inputs (all real, produced by running scanners on OWASP PyGoat):
  data/raw/bandit.csv        Bandit SAST findings (code issues, CWE mapped)
  data/raw/pipaudit.json     pip-audit dependency findings (CVE / GHSA / PYSEC)
  data/raw/cisa_kev.csv      CISA Known Exploited Vulnerabilities catalog

Output:
  data/vulnerability_scans.csv   one row per finding, standard columns

Usage:
  python -m app.core.build_dataset
"""
import csv
import json
import sys
from pathlib import Path

ROOT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
RAW = ROOT / "data" / "raw"
SCAN_DATE = "2026-12-11"
TARGET = "sample_repo/pygoat"

FIELDS = [
    "finding_id", "scanner", "finding_type", "rule_id", "cve_id", "aliases",
    "cwe", "severity", "confidence", "package", "installed_version",
    "fixed_version", "affected_file", "line", "title", "description",
    "in_cisa_kev", "status", "detected_at",
]


def load_kev():
    with open(RAW / "cisa_kev.csv", newline="", encoding="utf-8") as f:
        return {row["cveID"] for row in csv.DictReader(f)}


def bandit_rows():
    with open(RAW / "bandit.csv", newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            cwe = row["issue_cwe"].rstrip("/").split("/")[-1].replace(".html", "")
            path = row["filename"].split("pygoat/", 1)[-1]
            yield {
                "scanner": "bandit",
                "finding_type": "code",
                "rule_id": f'{row["test_id"]}:{row["test_name"]}',
                "cve_id": "",
                "aliases": "",
                "cwe": f"CWE-{cwe}" if cwe.isdigit() else cwe,
                "severity": row["issue_severity"].capitalize(),
                "confidence": row["issue_confidence"].capitalize(),
                "package": "",
                "installed_version": "",
                "fixed_version": "",
                "affected_file": f"{TARGET}/{path}",
                "line": row["line_number"],
                "title": row["test_name"],
                "description": row["issue_text"],
            }


def pipaudit_rows(kev):
    data = json.loads((RAW / "pipaudit.json").read_text(encoding="utf-8"))
    for dep in data["dependencies"]:
        for v in dep.get("vulns", []):
            ids = [v["id"], *v.get("aliases", [])]
            cve = next((i for i in ids if i.startswith("CVE-")), "")
            desc = " ".join(v.get("description", "").split())
            yield {
                "scanner": "pip-audit",
                "finding_type": "dependency",
                "rule_id": v["id"],
                "cve_id": cve,
                "aliases": ";".join(v.get("aliases", [])),
                "cwe": "",
                # pip-audit gives no severity; KEV listing is the only hard signal
                "severity": "Critical" if cve in kev else "Unrated",
                "confidence": "High",
                "package": dep["name"],
                "installed_version": dep["version"],
                "fixed_version": ";".join(v.get("fix_versions", [])),
                "affected_file": f"{TARGET}/requirements.txt",
                "line": "",
                "title": f'{dep["name"]} {dep["version"]}: {v["id"]}',
                "description": desc[:400],
            }


def main():
    kev = load_kev()
    rows = list(bandit_rows()) + list(pipaudit_rows(kev))
    out = ROOT / "data" / "vulnerability_scans.csv"
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        for i, r in enumerate(rows, 1):
            r["finding_id"] = f"SF-{i:04d}"
            r["in_cisa_kev"] = "yes" if r["cve_id"] and r["cve_id"] in kev else "no"
            r["status"] = "open"
            r["detected_at"] = SCAN_DATE
            w.writerow(r)
    code = sum(r["finding_type"] == "code" for r in rows)
    print(f"{len(rows)} findings ({code} code, {len(rows) - code} dependency) -> {out}")


if __name__ == "__main__":
    main()
