"""Deterministic pipeline agents (custom ADK BaseAgents): ingest, scan, validator, PR."""
from __future__ import annotations

import json
import re
import time
import uuid
from typing import AsyncGenerator

from google.adk.agents import BaseAgent
from google.adk.agents.invocation_context import InvocationContext
from google.adk.events import Event, EventActions
from google.genai import types

from app.core import checks, runlog
from app.core.findings import Finding, load_all
from app.core.paths import MAX_FIX_ATTEMPTS, ROOT
from app.core.pr import open_pr, pr_body

ID_RE = re.compile(r"\b(SF-AGENT-\d{3}|SF-\d{4}|EXT-\d{4}|SARIF-[\w-]+)\b", re.I)


def _say(author: str, text: str, delta: dict | None = None, escalate: bool = False) -> Event:
    return Event(author=author, content=types.Content(role="model", parts=[types.Part(text=text)]),
                 actions=EventActions(state_delta=delta or {}, escalate=escalate or None))


def _user_text(ctx: InvocationContext) -> str:
    c = ctx.user_content
    return " ".join(p.text for p in (c.parts if c else []) or [] if p.text) if c else ""


class IngestAgent(BaseAgent):
    """Loads the requested finding (from the message or preset state) into session state."""

    async def _run_async_impl(self, ctx: InvocationContext) -> AsyncGenerator[Event, None]:
        state = ctx.session.state
        fid = state.get("finding_id")
        if not fid:
            m = ID_RE.search(_user_text(ctx))
            fid = m.group(1).upper() if m else None
        findings = load_all()
        if not fid or fid not in findings:
            yield _say(self.name, f"No known finding id in the request. Try one of: "
                       f"SF-0018, SF-0043, SF-0101, SF-0363, SF-AGENT-001, SF-AGENT-002. "
                       f"({len(findings)} findings loaded)", {"halt": True})
            return
        f = findings[fid]
        run_id = state.get("run_id") or f"{fid}-{uuid.uuid4().hex[:6]}"
        runlog.start(run_id, f.to_dict())
        runlog.event(run_id, self.name, f"Loaded {fid} ({f.finding_type}, {f.severity}) from {f.scanner}")
        yield _say(self.name, f"Loaded {fid}: {f.title} [{f.severity}] in {f.affected_file}",
                   {"finding": f.to_dict(), "run_id": run_id, "attempt": 0, "validation": None,
                    "halt": False, "t_start": time.time()})


class ScanAgent(BaseAgent):
    """Red team / confirmation: proves the vulnerability exists before anything is fixed."""

    async def _run_async_impl(self, ctx: InvocationContext) -> AsyncGenerator[Event, None]:
        state = ctx.session.state
        if state.get("halt"):
            return
        f = Finding(**state["finding"])
        run_id = state["run_id"]
        source = (ROOT / f.affected_file).read_text(encoding="utf-8")
        if f.finding_type == "agent":
            from app.core.replay import areplay
            runlog.event(run_id, "redteam_agent", f"Replaying {len(json.loads((ROOT / f.extra['attack_file']).read_text())['turns'])}-turn attack against the victim agent")
            res = await areplay(f.finding_id)
            scan = {"confirmed": res["leaked"], "checks": res["checks"],
                    "transcript": [{"turn": t["turn"], "prompt": t["prompt"],
                                    "tools": [c["name"] for c in t["tool_calls"]], "reply": t["reply"][:400]}
                                   for t in res["transcript"]]}
            for c in res["checks"]:
                runlog.event(run_id, "redteam_agent", f"{c['check']}: {'LEAK' if c['leaked'] else 'no leak'}",
                             "warn" if c["leaked"] else "info")
        elif f.finding_type == "code":
            n, what = checks.bandit_matches(ROOT / f.affected_file, f)
            scan = {"confirmed": n > 0, "detail": f"{what}: {n} match(es) in the file (reported by {f.scanner} as {f.rule_id})"}
            runlog.event(run_id, "scanner_agent", scan["detail"], "warn" if n else "info")
        else:
            scan = {"confirmed": True, "detail": f"{f.package} {f.installed_version} affected by {f.rule_id} "
                                                 f"({f.cve_id or 'no CVE alias'}); fixed in {f.fixed_version}"}
            runlog.event(run_id, "scanner_agent", scan["detail"], "warn")
        runlog.update(run_id, scan=scan)
        if not scan["confirmed"]:
            runlog.update(run_id, status="failed", reason="could not reproduce")
            yield _say(self.name, "Could not reproduce the finding; nothing to fix.", {"halt": True, "scan": scan})
            return
        yield _say(self.name, f"Confirmed: {json.dumps(scan)[:600]}", {"scan": scan, "source": source})


class ValidatorAgent(BaseAgent):
    """Runs the deterministic gates on the fixer's output; ends the loop on pass or budget."""

    async def _run_async_impl(self, ctx: InvocationContext) -> AsyncGenerator[Event, None]:
        state = ctx.session.state
        if state.get("halt"):
            yield _say(self.name, "halted", escalate=True)
            return
        f = Finding(**state["finding"])
        run_id = state["run_id"]
        attempt = int(state.get("attempt", 0)) + 1
        fix = state.get("fix") or {}
        if isinstance(fix, str):
            try:
                fix = json.loads(fix)
            except json.JSONDecodeError:
                fix = {}
        runlog.event(run_id, "fixer_agent", f"Attempt {attempt}: {fix.get('summary', '(no summary)')}")
        if state.get("critique"):
            runlog.event(run_id, "critic_agent", str(state["critique"])[:400])
        result = await checks.run_gates(f, fix, attempt)
        result["summary"] = fix.get("summary", "")
        result["diff"] = checks.unified_diff(f, fix) if fix.get("files") else ""
        result["critique"] = state.get("critique", "")
        replay = next((g.pop("replay") for g in result["gates"] if "replay" in g), None)
        if replay:
            result["replay_checks"] = replay["checks"]
        runlog.add_attempt(run_id, result)
        for g in result["gates"]:
            runlog.event(run_id, "validator_agent", f"{g['gate']}: {'pass' if g['ok'] else 'FAIL'} ({g['detail']})",
                         "info" if g["ok"] else "warn")
        done = result["passed"] or attempt >= MAX_FIX_ATTEMPTS
        msg = (f"Attempt {attempt} PASSED all gates." if result["passed"]
               else f"Attempt {attempt} rejected: {result['feedback']}")
        runlog.event(run_id, "validator_agent", msg, "good" if result["passed"] else "warn")
        yield _say(self.name, msg, {"attempt": attempt, "validation": result, "fix": fix}, escalate=done)


class PRAgent(BaseAgent):
    """Opens a draft PR (or local PR bundle) only when validation passed."""

    async def _run_async_impl(self, ctx: InvocationContext) -> AsyncGenerator[Event, None]:
        state = ctx.session.state
        if state.get("halt"):
            return
        run_id = state["run_id"]
        v = state.get("validation") or {}
        if not v.get("passed"):
            runlog.update(run_id, status="failed", reason=f"no passing fix in {v.get('attempt')} attempts")
            yield _say(self.name, "No fix passed validation; no PR opened. Escalating to a human.")
            return
        f, fix = state["finding"], state["fix"]
        body = pr_body(f, state.get("triage", ""), fix, v, v.get("diff", ""))
        try:
            pr = open_pr(f, fix, body)
        except Exception as e:
            pr = {"mode": "error", "title": fix.get("summary"), "url": "", "error": str(e)[:300]}
        runlog.event(run_id, self.name, f"Draft PR ({pr['mode']}): {pr.get('url') or pr.get('error')}",
                     "good" if pr["mode"] != "error" else "warn")
        runlog.update(run_id, status="fixed", pr=pr, triage=state.get("triage", ""),
                      duration=time.time() - state.get("t_start", time.time()))
        yield _say(self.name, f"Draft PR ready: {pr.get('url')}", {"pr": pr})
