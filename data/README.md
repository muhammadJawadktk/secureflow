# SecureFlow dataset (real scanner output)

All findings are real: produced on 2026-12-11 by running real scanners on a real,
deliberately vulnerable app, OWASP PyGoat (MIT license, commit 2aa4cc1), copied to
sample_repo/pygoat. Nothing here is synthetic.

| File | What it is | Source |
|---|---|---|
| vulnerability_scans.csv | 429 unified findings, standard columns | built by app/core/build_dataset.py |
| raw/bandit.csv, raw/bandit.sarif | 130 SAST code findings (CWE mapped) | Bandit on sample_repo/pygoat |
| raw/pipaudit.json | 299 dependency advisories (289 with CVE ids) in 15 packages | pip-audit on pygoat/requirements.txt |
| raw/cisa_kev.csv | CISA Known Exploited Vulnerabilities catalog (2026-12-10) | github.com/cisagov/kev-data |

Rebuild: `python -m app.core.build_dataset`

Notes
- Dependency rows have severity "Unrated": pip-audit reports no CVSS. The triage agent
  rates them, or we enrich from OSV (api.osv.dev) if that host is allowed.
- No finding matched the CISA KEV list (in_cisa_kev = no for all rows).
- Any other scanner export can be dropped into data/imports/ as a CSV; the loader
  matches common column names (id, severity, file, cve, package, ...).
