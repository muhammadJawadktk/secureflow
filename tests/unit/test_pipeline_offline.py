"""Offline end-to-end test of the real pipeline wiring with Gemini replaced by stubs.

Everything except the three LLM agents is real: ingest, Bandit scan, LoopAgent, the
deterministic validator gates, retry on rejection, and the local draft-PR bundle.
The stub fixer first tries a cheat ('# nosec'), which the critic gate must reject,
then a real fix, which must pass the Bandit re-scan.
"""
import asyncio
import os
from pathlib import Path

import pytest
from google.adk.agents import BaseAgent, LoopAgent, SequentialAgent
from google.adk.apps import App
from google.adk.events import Event, EventActions
from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService
from google.genai import types

ROOT = Path(__file__).resolve().parents[2]


class Stub(BaseAgent):
    key: str
    values: list

    async def _run_async_impl(self, ctx):
        n = int(ctx.session.state.get("attempt", 0))
        v = self.values[min(n, len(self.values) - 1)]
        yield Event(author=self.name, actions=EventActions(state_delta={self.key: v}))


def test_pipeline_retries_then_fixes(tmp_path, monkeypatch):
    monkeypatch.setenv("SECUREFLOW_OUT", str(tmp_path))
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    import importlib
    import app.core.paths as paths
    importlib.reload(paths)
    for m in ("app.core.checks", "app.core.runlog", "app.core.pr", "app.agents.steps"):
        importlib.reload(importlib.import_module(m))
    from app.agents.steps import IngestAgent, PRAgent, ScanAgent, ValidatorAgent

    rel = "sample_repo/pygoat/dockerized_labs/a9_uckv_lab/app.py"
    src = (ROOT / rel).read_text()
    cheat = src.rstrip() + "  # nosec\n"
    good = src.replace("yaml.load(file.stream, Loader=yaml.Loader)", "yaml.safe_load(file.stream)")
    fixes = [{"files": [{"path": rel, "content": cheat}], "summary": "cheat", "explanation": "x"},
             {"files": [{"path": rel, "content": good}], "summary": "Use yaml.safe_load", "explanation": "y"}]

    root = SequentialAgent(name="secureflow", sub_agents=[
        IngestAgent(name="ingest_agent"), ScanAgent(name="scan_agent"),
        Stub(name="triage_agent", key="triage", values=["Root cause: unsafe yaml.load"]),
        LoopAgent(name="fix_validate_loop", max_iterations=3, sub_agents=[
            Stub(name="fixer_agent", key="fix", values=fixes),
            Stub(name="critic_agent", key="critique", values=["VERDICT: LOOKS_CORRECT"]),
            ValidatorAgent(name="validator_agent")]),
        PRAgent(name="pr_agent")])

    async def go():
        svc = InMemorySessionService()
        runner = Runner(app=App(root_agent=root, name="t"), session_service=svc)
        s = await svc.create_session(app_name="t", user_id="u")
        async for _ in runner.run_async(user_id="u", session_id=s.id,
                                        new_message=types.Content(role="user", parts=[types.Part(text="fix SF-0018")])):
            pass
        return (await svc.get_session(app_name="t", user_id="u", session_id=s.id)).state

    state = asyncio.run(go())
    assert state["attempt"] == 2
    assert state["validation"]["passed"] is True
    assert state["pr"]["mode"] == "local"
    assert Path(state["pr"]["url"]).exists()
