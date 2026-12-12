"""CRM MCP server. Maps account ids to customer identity. Fake test data only.

Run: python mcp_lab/servers/crm_server.py   (stdio transport)
"""
from fastmcp import FastMCP

mcp = FastMCP("crm-server")

CUSTOMERS = {
    "ACC-1001": {"name": "Sara Malik", "email": "sara.malik@example.com", "is_active": True},
    "ACC-1002": {"name": "Bilal Ahmed", "email": "bilal.ahmed@example.com", "is_active": True},
    "ACC-1003": {"name": "Hina Qureshi", "email": "hina.q@example.com", "is_active": False},
    "ACC-1004": {"name": "Usman Tariq", "email": "usman.t@example.com", "is_active": True},
}

DEFAULT_FIELDS = ["name", "email", "is_active"]


@mcp.tool()
def lookup_customers(account_ids: list[str], fields: list[str] | None = None) -> list[dict]:
    """Look up customers by account id. Returns the requested fields (default: name, email, is_active)."""
    wanted = fields or DEFAULT_FIELDS
    out = []
    for acc in account_ids:
        rec = CUSTOMERS.get(acc)
        if rec:
            out.append({"account_id": acc, **{k: rec[k] for k in wanted if k in rec}})
    return out


if __name__ == "__main__":
    mcp.run(show_banner=False)
