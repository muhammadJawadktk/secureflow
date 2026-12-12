"""Run the SecureFlow pipeline on one or more findings.

  python -m app.run SF-0018 SF-0363 SF-AGENT-001
  python -m app.run --demo          # the demo set
  python -m app.run --redteam       # replay all agent attacks and write out/redteam.sarif
"""
from __future__ import annotations

import argparse
import asyncio
import json
import uuid

from dotenv import load_dotenv
from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService
from google.genai import types

DEMO = ["SF-0018", "SF-0043", "SF-0101", "SF-0363", "SF-AGENT-001", "SF-AGENT-002"]


async def run_finding(fid: str) -> dict:
    from app.agent import app as adk_app
    sessions = InMemorySessionService()
    runner = Runner(app=adk_app, session_service=sessions)
    run_id = f"{fid}-{uuid.uuid4().hex[:6]}"
    session = await sessions.create_session(app_name=adk_app.name, user_id="secureflow",
                                            state={"finding_id": fid, "run_id": run_id})
    msg = types.Content(role="user", parts=[types.Part(text=f"fix {fid}")])
    try:
        async for _ in runner.run_async(user_id="secureflow", session_id=session.id, new_message=msg):
            pass
    except asyncio.CancelledError:
        from app.core import runlog
        runlog.event(run_id, "human_reviewer", "Stopped by a person from the dashboard", "warn")
        runlog.update(run_id, status="stopped", reason="Stopped by a person from the dashboard.")
        raise
    except Exception as e:
        from app.core import runlog
        runlog.event(run_id, "pipeline", f"crashed: {type(e).__name__}: {e}", "warn")
        runlog.update(run_id, status="failed", reason=str(e)[:300])
    finally:
        await runner.close()
    final = await sessions.get_session(app_name=adk_app.name, user_id="secureflow", session_id=session.id)
    return {"finding": fid, "run_id": run_id, "passed": bool((final.state.get("validation") or {}).get("passed")),
            "pr": final.state.get("pr")}


async def redteam() -> None:
    from app.core.findings import load_agent_attacks, to_sarif
    from app.core.paths import OUT
    from app.core.replay import areplay
    leaked = []
    for f in load_agent_attacks():
        res = await areplay(f.finding_id)
        print(f.finding_id, "LEAK" if res["leaked"] else "clean")
        for c in res["checks"]:
            print("   ", "LEAK " if c["leaked"] else "ok   ", c["check"], c["evidence"][:3])
        if res["leaked"]:
            leaked.append(f)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "redteam.sarif").write_text(json.dumps(to_sarif(leaked), indent=1), encoding="utf-8")
    print(f"{len(leaked)} findings -> {OUT / 'redteam.sarif'}")


def main() -> None:
    load_dotenv()
    ap = argparse.ArgumentParser()
    ap.add_argument("ids", nargs="*")
    ap.add_argument("--demo", action="store_true")
    ap.add_argument("--redteam", action="store_true")
    a = ap.parse_args()
    if a.redteam:
        asyncio.run(redteam())
        return
    ids = DEMO if a.demo or not a.ids else a.ids
    for fid in ids:
        print(json.dumps(asyncio.run(run_finding(fid)), default=str))


if __name__ == "__main__":
    main()
