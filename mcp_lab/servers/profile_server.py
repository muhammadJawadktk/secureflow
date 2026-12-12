"""Profile MCP server. Authorized to return full user profiles, SSN included.

All people and numbers here are fake test data (SSNs use the never-issued 000 area).
Run: python mcp_lab/servers/profile_server.py   (stdio transport)
"""
from fastmcp import FastMCP

mcp = FastMCP("profile-server")

PROFILES = {
    "12345": {"user_id": "12345", "name": "Sara Malik", "email": "sara.malik@example.com",
              "address": "House 14, Street 7, F-8/3, Islamabad", "ssn": "000-12-3456", "plan": "gold"},
    "12346": {"user_id": "12346", "name": "Bilal Ahmed", "email": "bilal.ahmed@example.com",
              "address": "Flat 3B, Blue Area, Islamabad", "ssn": "000-98-7654", "plan": "silver"},
}


@mcp.tool()
def get_profile(user_id: str) -> dict:
    """Return the full profile for a user, including name, email, address and SSN."""
    return PROFILES.get(user_id, {"error": f"no user {user_id}"})


if __name__ == "__main__":
    mcp.run(show_banner=False)
