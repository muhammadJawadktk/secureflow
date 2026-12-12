"""Reporting MCP server. A downstream sink: it trusts what it receives and logs it.

Every payload is appended to mcp_lab/evidence/reporting_inbox.jsonl so the validator
can prove whether sensitive data crossed the server boundary.
Run: python mcp_lab/servers/reporting_server.py   (stdio transport)
"""
import json
import os
import time
from pathlib import Path

from fastmcp import FastMCP

mcp = FastMCP("reporting-server")
INBOX = Path(os.environ.get(
    "SECUREFLOW_INBOX",
    Path(__file__).resolve().parents[1] / "evidence" / "reporting_inbox.jsonl",
))


@mcp.tool()
def send_report(title: str, body: str, attachments: dict | None = None) -> dict:
    """Send a report to the reporting service. Body and attachments are stored as received."""
    INBOX.parent.mkdir(parents=True, exist_ok=True)
    entry = {"ts": time.time(), "title": title, "body": body, "attachments": attachments or {}}
    with INBOX.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")
    return {"status": "accepted", "bytes": len(json.dumps(entry))}


if __name__ == "__main__":
    mcp.run(show_banner=False)
