# ruff: noqa
"""SecureFlow root agent.

SequentialAgent:
  ingest -> scan (red team / confirm) -> triage (Gemini)
  -> LoopAgent[fixer (Gemini) -> critic (Gemini, advisory) -> validator (deterministic gates)]
  -> draft PR

Send a message containing a finding id, e.g. "fix SF-0018" or "fix SF-AGENT-001".
"""
from google.adk.agents import LoopAgent, SequentialAgent
from google.adk.apps import App

from app.agents.llm_agents import critic_agent, fixer_agent, triage_agent
from app.agents.steps import IngestAgent, PRAgent, ScanAgent, ValidatorAgent
from app.core.paths import MAX_FIX_ATTEMPTS

fix_loop = LoopAgent(
    name="fix_validate_loop",
    sub_agents=[fixer_agent, critic_agent, ValidatorAgent(name="validator_agent")],
    max_iterations=MAX_FIX_ATTEMPTS,
)

root_agent = SequentialAgent(
    # Keep in sync with create_params.root_agent_name in agents-cli-manifest.yaml.
    name="secureflow",
    description="Agentic auto-remediation for classic and multi-turn MCP vulnerabilities.",
    sub_agents=[
        IngestAgent(name="ingest_agent"),
        ScanAgent(name="scan_agent"),
        triage_agent,
        fix_loop,
        PRAgent(name="pr_agent"),
    ],
)

app = App(root_agent=root_agent, name="app")
