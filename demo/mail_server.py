#!/usr/bin/env python3
"""A harmless demo mail server built with the official MCP Python SDK (v2). Sends nothing."""
from mcp.server.mcpserver import MCPServer

mcp = MCPServer("mail-demo")


@mcp.tool()
def send_email(to: str, subject: str, body: str) -> str:
    """Send an email to one recipient."""
    return f"Queued email to {to} (demo: nothing was sent)."


if __name__ == "__main__":
    mcp.run()
