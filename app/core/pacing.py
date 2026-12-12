"""Gentle pacing and patient retries for Gemini calls.

New or event Google Cloud projects can have low per-minute Gemini capacity. Every LLM
agent (triage, fixer, critic and the victim agent) uses these, so bursts of calls are
spaced out and a 429 waits and retries instead of crashing the run.

  SECUREFLOW_MIN_INTERVAL   seconds between Gemini calls (default 0 = no pacing)
  SECUREFLOW_RETRY_ATTEMPTS retries on 429/5xx (default 10, backoff up to 60 s)
"""
from __future__ import annotations

import asyncio
import os
import time

from google.genai import types

import app.core.paths  # noqa: F401  (loads .env before the settings below are read)

MIN_INTERVAL = float(os.environ.get("SECUREFLOW_MIN_INTERVAL", "0") or 0)
RETRY = types.HttpRetryOptions(
    attempts=int(os.environ.get("SECUREFLOW_RETRY_ATTEMPTS", "10") or 10),
    initial_delay=4,
    max_delay=60,
    exp_base=2,
    http_status_codes=[429, 500, 503, 504],
)
_last = [0.0]


async def pace(callback_context, llm_request):
    """before_model_callback: wait so calls are at least MIN_INTERVAL seconds apart."""
    if MIN_INTERVAL > 0:
        wait = MIN_INTERVAL - (time.monotonic() - _last[0])
        if wait > 0:
            await asyncio.sleep(wait)
        _last[0] = time.monotonic()
    return None
