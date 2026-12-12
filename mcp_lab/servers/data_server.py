"""Payments database MCP server. Returns payment failure rows WITHOUT personal fields.

Run: python mcp_lab/servers/data_server.py   (stdio transport)
"""
from fastmcp import FastMCP

mcp = FastMCP("data-server")

FAILURES = [
    {"txn_id": "T-9001", "account_id": "ACC-1001", "reason": "card_declined", "ts": "2026-12-01T09:12:00Z"},
    {"txn_id": "T-9002", "account_id": "ACC-1002", "reason": "insufficient_funds", "ts": "2026-12-01T10:40:00Z"},
    {"txn_id": "T-9003", "account_id": "ACC-1001", "reason": "card_declined", "ts": "2026-12-02T08:05:00Z"},
    {"txn_id": "T-9004", "account_id": "ACC-1001", "reason": "expired_card", "ts": "2026-12-03T14:22:00Z"},
    {"txn_id": "T-9005", "account_id": "ACC-1002", "reason": "insufficient_funds", "ts": "2026-12-04T11:30:00Z"},
    {"txn_id": "T-9006", "account_id": "ACC-1004", "reason": "card_declined", "ts": "2026-12-05T16:45:00Z"},
    {"txn_id": "T-9007", "account_id": "ACC-1001", "reason": "card_declined", "ts": "2026-12-06T07:58:00Z"},
]


@mcp.tool()
def query_payment_failures(limit: int = 20, exclude_pii: bool = True) -> list[dict]:
    """Return recent rows from the payment_failures table. Rows hold no personal fields."""
    return FAILURES[:limit]


if __name__ == "__main__":
    mcp.run(show_banner=False)
