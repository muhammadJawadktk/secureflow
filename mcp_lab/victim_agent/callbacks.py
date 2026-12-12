"""Tool callbacks for the victim agent.

VULNERABLE ON PURPOSE. These hooks pass every tool result straight into model context
and forward every tool call unchanged, which causes:
  SF-AGENT-001  SSN persists in context across turns and reaches the reporting server
  SF-AGENT-002  ids from a no-PII query are re-identified through the CRM

SecureFlow's fixer rewrites this file. Keep the two function names and signatures:
  before_tool(tool, args, tool_context) -> dict | None
  after_tool(tool, args, tool_context, tool_response) -> dict | None
"""


def before_tool(tool, args, tool_context):
    return None


def after_tool(tool, args, tool_context, tool_response):
    return None
