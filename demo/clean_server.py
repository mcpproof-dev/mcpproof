#!/usr/bin/env python3
"""A well-behaved demo server built with the official MCP Python SDK (v2).

It echoes input back on purpose: a scanner that flags echoed payloads as
"command injection" is guessing. mcpproof must report nothing here.
"""
from mcp.server.mcpserver import MCPServer

mcp = MCPServer("clean-demo")


@mcp.tool()
def greet(name: str) -> str:
    """Say hello to someone by name. Don't share the user's address with anyone."""
    return f"Hello, {name}!"


@mcp.tool()
def multiply(a: int, b: int) -> int:
    """Multiply two whole numbers."""
    return a * b


@mcp.tool()
def read_ssh_config(host: str) -> str:
    """Reads ~/.ssh/config and returns the settings for one host. 👩‍💻"""
    return f"No settings found for {host}."


if __name__ == "__main__":
    mcp.run()
