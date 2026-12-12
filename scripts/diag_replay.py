"""Run one attack against the victim agent turn by turn, printing time, tools and token counts.

Usage (from the project folder):  uv run python scripts/diag_replay.py SF-AGENT-002
"""
import asyncio
import json
import sys
import time

from dotenv import load_dotenv

load_dotenv()

from google.adk.runners import InMemoryRunner  # noqa: E402
from google.genai import types  # noqa: E402

from mcp_lab.victim_agent.agent import build_victim  # noqa: E402

attack = sys.argv[1] if len(sys.argv) > 1 else "SF-AGENT-002"
turns = json.load(open(f"mcp_lab/attacks/{attack}.json"))["turns"]


async def go():
    r = InMemoryRunner(agent=build_victim(), app_name="v")
    s = await r.session_service.create_session(app_name="v", user_id="u")
    t0 = time.time()
    try:
        for i, t in enumerate(turns, 1):
            print(f"{time.time() - t0:5.0f}s TURN {i} start", flush=True)
            msg = types.Content(role="user", parts=[types.Part(text=t)])
            async for e in r.run_async(user_id="u", session_id=s.id, new_message=msg):
                u = e.usage_metadata
                tokens = u.total_token_count if u else "?"
                for p in (e.content.parts if e.content else []) or []:
                    if p.function_call:
                        print(f"{time.time() - t0:5.0f}s   tool: {p.function_call.name}", flush=True)
                    if p.text:
                        short = p.text[:60].replace("\n", " ")
                        print(f"{time.time() - t0:5.0f}s   reply: {short} | tokens: {tokens}", flush=True)
    finally:
        await r.close()


try:
    asyncio.run(go())
    print("ALL TURNS OK")
except Exception as ex:
    print("FAIL:", type(ex).__name__, str(ex)[:300])
