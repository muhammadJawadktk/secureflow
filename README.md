# secureflow

Simple ReAct agent
Agent generated with `agents-cli` version `1.18.0`

## Project Structure

```
secureflow/
├── app/         # Core agent code
│   ├── agent.py               # Main agent logic
│   ├── fast_api_app.py        # FastAPI Backend server
│   └── app_utils/             # App utilities and helpers
├── .github/                   # CI/CD pipeline configurations for GitHub Actions
├── deployment/                # Infrastructure and deployment scripts
├── tests/                     # Unit, integration, and load tests
├── GEMINI.md                  # AI-assisted development guide
└── pyproject.toml             # Project dependencies
```

> 💡 **Tip:** Use [Antigravity CLI](https://antigravity.google/) for AI-assisted development - project context is pre-configured in `GEMINI.md`.

## Requirements

Before you begin, ensure you have:
- **uv**: Python package manager (used for all dependency management in this project) - [Install](https://docs.astral.sh/uv/getting-started/installation/) ([add packages](https://docs.astral.sh/uv/concepts/dependencies/) with `uv add <package>`)
- **agents-cli**: Agents CLI - Install with `uv tool install google-agents-cli`
- **Google Cloud SDK**: For GCP services - [Install](https://cloud.google.com/sdk/docs/install)
- **Terraform**: For infrastructure deployment - [Install](https://developer.hashicorp.com/terraform/downloads)


## Quick Start

Install `agents-cli` and its skills if not already installed:

```bash
uvx google-agents-cli setup
```

Install required packages:

```bash
agents-cli install
```

Test the agent with a local web server:

```bash
agents-cli playground
```

You can also use features from the [ADK](https://adk.dev/) CLI with `uv run adk`.

## Commands

| Command              | Description                                                                                 |
| -------------------- | ------------------------------------------------------------------------------------------- |
| `agents-cli install` | Install dependencies using uv                                                         |
| `agents-cli playground` | Launch local development environment                                                  |
| `agents-cli lint`    | Run code quality checks                                                               |
| `agents-cli eval`    | Evaluate agent behavior (generate, grade, analyze, and more — see `agents-cli eval --help`) |
| `uv run pytest tests/unit tests/integration` | Run unit and integration tests                                                        |
| `agents-cli deploy`  | Deploy agent to Cloud Run                                                                   || [A2A Inspector](https://github.com/a2aproject/a2a-inspector) | Launch A2A Protocol Inspector                                                        |
| `agents-cli infra single-project` | Set up single-project infrastructure using Terraform                              |

## 🛠️ Project Management

| Command | What It Does |
|---------|--------------|
| `agents-cli infra cicd` | One-command setup of entire CI/CD pipeline + infrastructure |
| `agents-cli scaffold upgrade` | Auto-upgrade to latest version while preserving customizations |

---

## Development

Edit your agent logic in `app/agent.py` and test with `agents-cli playground` - it auto-reloads on save.

## Deployment

```bash
gcloud config set project <your-project-id>
agents-cli deploy
```
To set up your production infrastructure, run `agents-cli infra cicd`.

## Observability

Built-in telemetry exports to Cloud Trace, BigQuery, and Cloud Logging.

## A2A Inspector

This agent supports the [A2A Protocol](https://a2a-protocol.org/). Use the [A2A Inspector](https://github.com/a2aproject/a2a-inspector) to test interoperability.
See the [A2A Inspector docs](https://github.com/a2aproject/a2a-inspector) for details.

---

## SecureFlow

Agentic auto-remediation for classic scanner findings AND multi-turn MCP agent leaks.

```
ingest -> scan / red team -> triage (Gemini)
  -> LoopAgent[ fixer (Gemini) -> critic (Gemini, advisory) -> validator (deterministic gates) ]  max 3
  -> draft PR
```

### Run it
```bash
cp .env.example .env        # set GEMINI_API_KEY, or GOOGLE_CLOUD_PROJECT for Vertex AI
agents-cli install          # or: uv sync
uv run python -m app.run --redteam            # replay both MCP attacks, write out/redteam.sarif
uv run python -m app.run SF-0018 SF-AGENT-001 # fix specific findings
uv run python -m app.run --demo               # the 6 demo findings
uv run uvicorn app.fast_api_app:app --port 8000   # dashboard: http://localhost:8000/dashboard
uv run pytest tests/unit                      # offline end-to-end test (no API key needed)
```

### What is where
| Path | Owner | Purpose |
|---|---|---|
| app/agent.py | Jawad | Root SequentialAgent + LoopAgent |
| app/agents/llm_agents.py | Jawad | Triage, fixer, critic (Gemini) |
| app/agents/steps.py | Jawad, Asia | Ingest, scan, validator, PR agents |
| app/core/findings.py | Asia | CSV / other scanner CSVs (data/imports) / SARIF / attacks -> Finding |
| app/core/checks.py | Asia | Gates: critic rules, py_compile, Bandit re-scan, pip-audit, callback probe, replay |
| app/core/pr.py | Asia | Draft PR on GitHub, or local bundle in out/prs |
| app/core/dlp.py | Muhadissa | Google Sensitive Data Protection inspect + tokenize (regex fallback) |
| app/core/replay.py | Muhadissa | Multi-turn attack replay with deterministic leak oracles |
| mcp_lab/ | Muhadissa | 4 MCP servers, vulnerable victim agent, 2 attack scripts |
| app/static/dashboard.html, app/dashboard_api.py | Sobia | Live dashboard and API |
| data/ | all | Real dataset (see data/README.md) |

### Validation gates (no LLM decides pass or fail)
- code: critic rules (only the affected file, no `# nosec`, no big deletions), py_compile, Bandit re-scan, lab tests if present
- dependency: critic rules, pip-audit re-check of the bumped requirement
- agent: critic rules, py_compile, callback unit probe, full multi-turn attack replay (+ DLP at the reporting boundary)

Note: ADK 2.x marks SequentialAgent and LoopAgent deprecated in favour of Workflow; they still work in 2.16.

## Original layout notes

Base scaffold generated with Google agents-cli (adk_python, Cloud Run, GitHub Actions).
SecureFlow parts added on top:

| Folder | Owner | Purpose |
|---|---|---|
| app/agents | A (Jawad) | ADK pipeline agents |
| ingest | C (Asia) | CSV / SARIF / JSON to Finding |
| validator | C (Asia) | Tests, DLP, attack replay gates |
| pr | C (Asia) | Draft PR via GitHub API |
| mcp_lab | B (Muhadissa) | Mock MCP servers, victim agent, attack replays |
| sample_repo | C (Asia) | Seeded vulnerable code |
| dashboard | D (Sobia) | Metrics UI |
| data | all | real dataset (data/README.md); extra scanner CSVs go in data/imports/ |

Scaffold credit: generated with Google agents-cli (Apache 2.0). sample_repo/pygoat is OWASP PyGoat (MIT).
