# SecureFlow

**AI agents that find security holes, fix them, and prove every fix.**

SecureFlow connects security scan results to a Gemini powered remediation pipeline built with the Google Agent Development Kit (ADK). It analyzes each vulnerability, generates a targeted fix with an explanation, validates the fix with real security tools and tests, and opens a draft pull request for a human to review. It also finds and fixes a new class of risk that scanners cannot see: AI assistants that leak private data across conversation turns and across MCP tool servers.

| | |
|---|---|
| **Live dashboard** | https://secureflow-945127155394.us-central1.run.app/dashboard |
| **Source code** | https://github.com/muhammadJawadktk/secureflow |
| **Demo video** | 2 min 49 s walkthrough (see submission) |
| **Team** | Muhammad Jawad, Muhadissa, Asia Qayoum, Sobia Zahra |

---

## 1. Problem

Security scanners such as Bandit, Snyk, SonarQube and Dependabot are good at finding vulnerabilities, but fixing them is manual. A developer reads the advisory, studies the code, writes a patch, tests it and opens a pull request for every finding. With hundreds of findings, the backlog grows and flaws stay open for months (252 days on average, Veracode State of Software Security 2025).

There is also a new blind spot. Companies now connect AI assistants to their systems through MCP (Model Context Protocol) tool servers. We showed two real leaks:

1. **Sensitive data persistence:** the assistant reads a customer's SSN, is told "do not share the SSN", and still sends it to another server a few turns later.
2. **Cross server re identification:** one server returns only account IDs, another maps IDs to names; joined across turns, the assistant reveals who failed to pay.

Each tool call looks normal on its own, so no code scanner detects these leaks.

## 2. Solution

SecureFlow runs five steps for every finding:

1. **Find:** load findings from SARIF, JSON (Bandit, pip audit) or CSV, scan any GitHub repository by link, or run our red team attacks.
2. **Prove:** re run the scanner, or replay the attack, to confirm the hole is real before fixing anything.
3. **Understand:** Gemini explains the root cause, the impact and the smallest safe fix.
4. **Fix and check:** Gemini writes the fix; rule based checks decide pass or fail (scope, no suppression, no large deletion, syntax, scanner re scan, security regression tests, dependency audit, attack replay). Up to three tries, with the rejection reason fed back to Gemini.
5. **Hand over:** a draft pull request with the explanation, every check result and the diff. A human approves or requests changes. Nothing merges by itself.

**What is new:** the AI never approves its own work, every fix carries machine checked evidence, and the same pipeline fixes AI agent data leaks by rewriting the agent's tool filters and replaying the attack to prove the leak is closed.

## 3. Technology stack

| Layer | Technology | Role in SecureFlow |
|---|---|---|
| Agents | **Google ADK** (SequentialAgent, LoopAgent, LlmAgent, custom BaseAgent) | Orchestrates seven agents and the fix loop |
| Reasoning | **Gemini** on **Vertex AI** (cloud) or **Google AI Studio** Gemini API (local) | Triage, fix generation with structured output, code review |
| Privacy | **Google Cloud Sensitive Data Protection (DLP)** | Detects and tokenizes SSNs in agent tool results |
| Hosting | **Cloud Run** | Runs the FastAPI backend, dashboard and MCP lab |
| CI/CD | **Cloud Build**, **Artifact Registry** | Tests, security self scan, image build, deploy (`cloudbuild.yaml`) |
| Storage | **Firestore** | Durable copy of every run |
| Secrets | **Secret Manager** | GitHub token for pull requests |
| Starter | **Google agents-cli** (ADK starter template) | Project scaffold, FastAPI server, telemetry |
| Agent tools | **MCP** via FastMCP and ADK McpToolset | Four tool servers for the victim agent |
| Security tools | Bandit, pip audit, py_compile, pytest | Deterministic validation |
| Backend | Python 3.12, FastAPI, uvicorn | API and dashboard |
| Code hosting | GitHub REST API | Draft pull requests, merge tracking |

## 4. Architecture

```mermaid
flowchart LR
  IN[Scan results<br>SARIF, JSON, CSV<br>GitHub repo link<br>attack scripts] --> ING[Ingest agent]
  ING --> SCN[Scan agent<br>proves the hole]
  SCN --> TRI[Triage agent<br>Gemini]
  TRI --> LOOP
  subgraph LOOP[Fix loop, up to 3 tries]
    FIX[Fixer agent<br>Gemini] --> CRI[Critic agent<br>Gemini, advisory]
    CRI --> VAL[Validator agent<br>rule based checks]
    VAL -- rejected, reason fed back --> FIX
  end
  VAL -- passed --> PR[PR agent<br>draft pull request]
  PR --> HUM[Human review<br>approve or merge]
  SCN -. replay .-> LAB[MCP lab<br>victim agent plus 4 MCP servers]
  VAL -. replay .-> LAB
```

**How the agents coordinate.** All seven agents run in one ADK session and share its session state. Each agent reads what earlier agents wrote and writes its own result (`finding`, `scan`, `triage`, `fix`, `critique`, `validation`, `pr`). There are no network calls between agents. The Validator ends the loop with an ADK escalate event when a fix passes or after the third try.

| Agent | Type | Job |
|---|---|---|
| Ingest | Python (BaseAgent) | Loads the finding |
| Scan | Python (BaseAgent) | Confirms it with Bandit, pip audit or attack replay |
| Triage | Gemini (LlmAgent) | Root cause, impact, fix strategy |
| Fixer | Gemini (LlmAgent, structured output) | Writes the fixed file |
| Critic | Gemini (LlmAgent) | Reviews the change (advisory only) |
| Validator | Python (BaseAgent) | Runs the gates and decides |
| PR | Python (BaseAgent) | Opens a draft pull request or saves a review bundle |

**MCP security lab** (`mcp_lab/`). A Gemini customer operations assistant connected through MCP (stdio) to four FastMCP servers: profiles (with fake SSNs), payments, CRM and a reporting inbox. Attack scripts in `mcp_lab/attacks/` are replayed turn by turn in one session, and Python oracles check whether the SSN entered the model context, reached the reporting server, or appeared in a reply, and whether identities were rebuilt across servers. The fix is a rewritten `callbacks.py` that tokenizes sensitive values with Google DLP and restricts identity fields.

**Dashboard.** Live view of the backlog and trend, MTTR, fix acceptance rate (GitHub merges plus reviewer approvals), import of scanner reports, GitHub repository scan with commit watching, per run story (proof, diagnosis, every try and check, before and after leak view, pull request and review), and stop controls.

## 5. Repository layout

```
app/
  agent.py              ADK pipeline (SequentialAgent with the fix LoopAgent)
  agents/llm_agents.py  Triage, fixer and critic agents (Gemini)
  agents/steps.py       Ingest, scan, validator and PR agents
  core/findings.py      Finding schema; CSV, SARIF, JSON and attack loaders
  core/checks.py        Validation gates
  core/replay.py        Attack replay and leak oracles
  core/dlp.py           Google DLP with local fallback
  core/pr.py            GitHub draft PRs, merge status, local bundles
  core/repo_scan.py     Scan any GitHub repository by link
  core/runlog.py        Run log (runs.json and Firestore)
  dashboard_api.py      Dashboard API
  static/dashboard.html Dashboard UI
mcp_lab/                Victim agent, four MCP servers, attack scripts
data/                   Real dataset: 429 findings from Bandit and pip audit on OWASP PyGoat
sample_repo/pygoat/     Vulnerable target app, with security regression tests
tests/                  Offline pipeline test
scripts/                Cloud Run deploy script, attack diagnostics
cloudbuild.yaml         Cloud Build CI/CD pipeline
Dockerfile              Container image
```

## 6. Setup

**Requirements:** Python 3.11 to 3.13, [uv](https://docs.astral.sh/uv/), and either a Gemini API key from Google AI Studio or a Google Cloud project with Vertex AI.

```bash
git clone https://github.com/muhammadJawadktk/secureflow.git
cd secureflow
uv sync
```

**Configure** (create a `.env` file, never commit it):

```bash
# Option A: Gemini API key from Google AI Studio
GOOGLE_API_KEY=your_key
GOOGLE_GENAI_USE_VERTEXAI=False

# Option B: Vertex AI
GOOGLE_GENAI_USE_VERTEXAI=True
GOOGLE_CLOUD_PROJECT=your_project
GOOGLE_CLOUD_LOCATION=global

# Optional
SECUREFLOW_MODEL=gemini-3.5-flash
SECUREFLOW_DLP=1                 # use Google DLP (needs a project)
GITHUB_TOKEN=...                 # open real draft PRs
GITHUB_REPO=owner/repo
```

**Run:**

```bash
uv run uvicorn app.fast_api_app:app --port 8000     # dashboard at http://localhost:8000/dashboard
uv run python -m app.run SF-0018                    # fix one finding from the command line
uv run python -m app.run --redteam                  # replay both AI agent attacks
uv run pytest tests/unit                            # offline tests (no API key needed)
```

**Deploy to Google Cloud:**

```bash
PROJECT_ID=your_project bash scripts/deploy_cloud_run.sh        # first deploy: APIs, IAM, Firestore, Cloud Run
gcloud builds submit --config cloudbuild.yaml                   # CI/CD: tests, self scan, Artifact Registry, Cloud Run
```

**Deploy to Vercel (no Google Cloud project needed):**

Import the repository at vercel.com/new and add the environment variables `GOOGLE_API_KEY` (Google AI Studio key), and optionally `GITHUB_TOKEN` and `GITHUB_REPO` for real draft pull requests. Vercel runs `index.py` as one Python function (`vercel.json` allows 300 s per request) and installs `requirements.txt`. The data folders are copied to `/tmp` at start up because the rest of the Vercel file system is read only, and the dashboard starts with the real runs recorded in `data/demo_runs.json`. To keep the run history in Google Firestore (free Firebase project, no billing needed), paste a service account key JSON into `GOOGLE_CREDENTIALS_JSON`: every instance then writes and reads the same runs. Google DLP needs a billed project; without one, SSN detection uses the built in pattern fallback.

## 7. Results

| Result | Value |
|---|---|
| Real findings in the dataset | 429 (130 Bandit, 299 pip audit) |
| Demo findings fixed and proven | 6 of 6 (3 code bugs, 1 old library, 2 AI agent leaks) |
| AI agent leaks blocked on replay | 2 of 2 |
| Bad AI fixes caught by the validator | 1 (rejected for deleting code, fixed on the second try) |
| Fastest live fix | 11 seconds, including security regression tests |
| Fixes merged without a human | 0 |

## 8. Limitations

Code scanning covers Python (Bandit); other languages can be imported through SARIF. Validation runs in a temporary workspace on the same machine, not an isolated sandbox. The dashboard has no login in this demo deployment. Attack replay is one trial per run, and model behavior varies between runs.

## 9. Team and contributions

| Member | Role | Contributions |
|---|---|---|
| **Muhammad Jawad** | Team lead, agent lead | Idea and design; ADK pipeline and fix loop; triage, fixer and critic agents; Gemini pacing and retries; Cloud Run deployment and Cloud Build CI/CD |
| **Muhadissa** | Security and MCP | MCP security lab: four MCP servers, victim agent and callbacks, both attack scripts, attack replay engine and leak oracles, Google DLP integration |
| **Asia Qayoum** | Backend and validation | Dataset from Bandit and pip audit, finding schema and loaders, validation gates, ingest, scan, validator and PR agents, GitHub pull requests, tests |
| **Sobia Zahra** | Frontend and documentation | Dashboard UI and API, run log and Firestore, GitHub repository scanner, FastAPI server, documentation |

All people, SSNs and records in the lab are fake test data.
