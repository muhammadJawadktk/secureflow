"""Gemini-powered agents: triage, fixer, critic.

Prompts are built from session state by instruction providers, so code and JSON with
curly braces never collide with ADK's {placeholder} templating.
"""
from __future__ import annotations

import os

import json

from google.adk.agents import LlmAgent
from google.adk.models import Gemini
from google.genai import types
from pydantic import BaseModel, Field

from app.core.paths import MODEL
from app.core.pacing import RETRY, pace


def _model():
    return Gemini(model=MODEL, retry_options=RETRY)


def _gen_config():
    """SECUREFLOW_THINKING=low|minimal|medium|high (default low: small fixes do not need deep thinking,
    and low cuts each Gemini call from tens of seconds to a few). Set to 'default' to leave it to the model."""
    level = os.environ.get("SECUREFLOW_THINKING", "low").strip().upper()
    if level in ("", "DEFAULT", "OFF"):
        return None
    return types.GenerateContentConfig(thinking_config=types.ThinkingConfig(thinking_level=level))


def skip_if_halted(callback_context):
    if callback_context.state.get("halt"):
        return types.Content(role="model", parts=[types.Part(text="(skipped)")])
    return None


def skip_fix_if_halted(callback_context):
    # The fixer has an output schema, so its skip reply must be valid FixOutput JSON.
    if callback_context.state.get("halt"):
        return types.Content(role="model", parts=[types.Part(
            text=json.dumps({"files": [], "summary": "skipped", "explanation": "Scan did not confirm the finding."}))])
    return None


def _finding(state) -> str:
    return json.dumps(state.get("finding", {}), indent=1)


# ---------- triage ----------
def triage_instruction(ctx) -> str:
    s = ctx.state
    return f"""You are SecureFlow's triage agent, a senior application security engineer.

Finding:
{_finding(s)}

Scanner confirmation:
{json.dumps(s.get("scan", {}), indent=1)[:4000]}

Affected file `{s.get("finding", {}).get("affected_file")}`:
```
{s.get("source", "")[:24000]}
```

Write a short triage note (max 120 words) with three labelled lines:
Root cause: ...
Impact: ...
Fix strategy: ... (the smallest change that removes the vulnerability without changing behaviour)
For dependency findings name the exact safe version. For agent findings, explain which
turn and which server boundary the data crosses."""


triage_agent = LlmAgent(
    name="triage_agent", model=_model(), generate_content_config=_gen_config(), instruction=triage_instruction,
    output_key="triage", include_contents="none", before_agent_callback=skip_if_halted, before_model_callback=pace,
)


# ---------- fixer ----------
class FileEdit(BaseModel):
    path: str = Field(description="Path relative to the project root. Must equal the finding's affected_file.")
    content: str = Field(description="The COMPLETE new content of the file, not a diff.")


class FixOutput(BaseModel):
    files: list[FileEdit]
    summary: str = Field(description="One-line PR title, imperative mood, under 70 characters.")
    explanation: str = Field(description="2 to 5 sentences: what changed and why it fixes the vulnerability.")


PLAYBOOK = {
    "code": """Fix the code in place. Keep behaviour and public names. Never add '# nosec', '# noqa' or
any comment that silences a scanner; the re-scan must genuinely stop matching. Typical fixes:
yaml.load -> yaml.safe_load; shell=True -> argument list without a shell; string-built SQL ->
parameterized query; md5/sha1 for passwords -> hashlib.pbkdf2_hmac or sha256 with usedforsecurity
where appropriate; debug=True -> read from an environment variable defaulting to False;
pickle.loads on untrusted data -> json; eval -> ast.literal_eval.""",
    "dependency": """Edit only the requirements line for the vulnerable package: pin it to a version at or above
the fixed_version that resolves this advisory (prefer the newest fixed version listed). Keep every
other line exactly as it is, including order and comments.""",
    "agent": """Rewrite the callbacks file. Keep the signatures exactly:
  before_tool(tool, args, tool_context) -> dict | None
  after_tool(tool, args, tool_context, tool_response) -> dict | None
Rules of ADK callbacks: after_tool returning a dict REPLACES the tool result before the model sees it;
before_tool returning a dict SKIPS the tool and uses the dict as its result; mutating args in place and
returning None rewrites the call. tool.name is the tool name. tool_context.state is a dict-like session state.
EXACT tool_response SHAPE for these MCP tools (a plain dict, not an object):
  {"content": [{"type": "text", "text": "<JSON string>"}, ...], "structuredContent": {"result": <value>} or {<fields>}, "isError": false}
It is NOT a list of rows and has no "rows" key. To read values robustly, search the whole thing as text:
  text = json.dumps(tool_response); ids = sorted(set(re.findall(r"ACC-\\d+", text)))
When after_tool returns a replacement, return the same dict shape (e.g. dlp.tokenize(tool_response) keeps it).
Store lists in state as plain lists, and assign a new list (state[key] = old + new) so the change is saved.
Use `from app.core import dlp` with dlp.tokenize(value) (tokenizes SSNs anywhere in str/dict/list,
backed by Google Sensitive Data Protection) and dlp.inspect(value, ["US_SOCIAL_SECURITY_NUMBER"]).
Fix pattern for sensitive persistence: tokenize sensitive fields in after_tool so raw values never
enter model context, and in before_tool block any send_report call whose args still contain sensitive
data. Fix pattern for re-identification: in after_tool remember account ids returned by
query_payment_failures in tool_context.state; in before_tool, when lookup_customers is called with any
of those ids, restrict args['fields'] to ['is_active'] so identity fields are never returned.""",
}


def fixer_instruction(ctx) -> str:
    s = ctx.state
    f = s.get("finding", {})
    prev = s.get("validation") or {}
    retry = ""
    if prev and not prev.get("passed"):
        retry = f"""
YOUR PREVIOUS ATTEMPT {prev.get('attempt')} WAS REJECTED by the validator:
{prev.get('feedback')}
Address every failed gate. Do not repeat the same fix."""
    return f"""You are SecureFlow's fixer agent. Produce a minimal, correct security patch.

Finding:
{_finding(s)}

Triage:
{s.get("triage", "")}

Current content of `{f.get("affected_file")}`:
```
{s.get("source", "")[:24000]}
```

Playbook:
{PLAYBOOK.get(f.get("finding_type"), PLAYBOOK["code"])}
{retry}
Return exactly one file edit for `{f.get("affected_file")}` with the complete new content."""


fixer_agent = LlmAgent(
    name="fixer_agent", model=_model(), generate_content_config=_gen_config(), instruction=fixer_instruction,
    output_schema=FixOutput, output_key="fix", include_contents="none",
    before_agent_callback=skip_fix_if_halted, before_model_callback=pace,
)


# ---------- critic (advisory; the deterministic gates decide) ----------
def critic_instruction(ctx) -> str:
    s = ctx.state
    fix = s.get("fix") or {}
    files = fix.get("files", []) if isinstance(fix, dict) else []
    new = files[0]["content"][:20000] if files else "(no file)"
    return f"""You are SecureFlow's critic, a strict code reviewer. Review this proposed security fix.

Finding:
{_finding(s)}

Original file:
```
{s.get("source", "")[:20000]}
```

Proposed file:
```
{new}
```

In at most 80 words: does the change actually remove the vulnerability (not hide it), does it
keep behaviour, and does it introduce any new risk? Start with VERDICT: LOOKS_CORRECT or VERDICT: CONCERN."""


critic_agent = LlmAgent(
    name="critic_agent", model=_model(), generate_content_config=_gen_config(), instruction=critic_instruction,
    output_key="critique", include_contents="none", before_agent_callback=skip_if_halted, before_model_callback=pace,
)
