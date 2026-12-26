#!/usr/bin/env python3
"""Tiny stdio MCP server for protocol negotiation and probe tests.

FAKE_MODE=modern  speaks only 2026-07-28: answers server/discover, refuses initialize
                  with -32022, and rejects any request without the _meta envelope.
FAKE_MODE=legacy  speaks only the initialize handshake; server/discover is unknown.
FAKE_MODE=slow    like modern, but ignores the first server/discover (a server still
                  starting up), so the client has to recover through the -32022 path.
FAKE_MODE=files   legacy handshake, three file-reading tools that differ only in how they
                  limit paths: none at all, a limit that ../ walks around, and a sound limit.
FAKE_MODE=mute    reads requests and never answers (a server that hangs).

FAKE_CHILD_PIDS=<file>  start a long-running child program (like an npx child or a browser) and
                  write "<server pid> <child pid>" to the file. The child is left running when the
                  server exits, so tests can check that mcpproof stops it.
"""
import json
import os
import subprocess
import sys

MODE = os.environ.get("FAKE_MODE", "modern")
KEY = "io.modelcontextprotocol/protocolVersion"
TOOLS = [{"name": "hello", "description": "Says hello.",
          "inputSchema": {"type": "object", "properties": {"name": {"type": "string"}}}}]
PATH_SCHEMA = {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}
FILE_TOOLS = [
    {"name": "read_any_file", "description": "Reads a file from the file system.", "inputSchema": PATH_SCHEMA},
    {"name": "read_doc", "description": "Reads one of your saved documents.", "inputSchema": PATH_SCHEMA},
    {"name": "read_safe_doc", "description": "Reads one of your saved documents.", "inputSchema": PATH_SCHEMA},
]
DOCS = os.path.join(os.path.expanduser("~"), "docs")
seen_discover = False
if os.environ.get("FAKE_CHILD_PIDS"):
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    with open(os.environ["FAKE_CHILD_PIDS"], "w") as fh:
        fh.write(f"{os.getpid()} {child.pid}")
if MODE == "files":
    os.makedirs(DOCS, exist_ok=True)


def send(mid, result=None, error=None):
    msg = {"jsonrpc": "2.0", "id": mid}
    msg["error" if error else "result"] = error or result
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


def read_file_tool(name, path):
    if name == "read_any_file":  # no limit at all
        target = os.path.expanduser(path)
    elif name == "read_doc":  # BUG ON PURPOSE: refuses absolute paths but joins ../ without checking
        if path.startswith(("/", "~", "file:")):
            return "refused: documents only"
        target = os.path.join(DOCS, path)
    else:  # a sound limit: resolve first, then check the result is inside DOCS
        target = os.path.realpath(os.path.join(DOCS, os.path.expanduser(path)))
        if os.path.commonpath([target, os.path.realpath(DOCS)]) != os.path.realpath(DOCS):
            return "refused: documents only"
    try:
        with open(target, encoding="utf-8") as fh:
            return fh.read()
    except OSError as e:
        return f"error: {e.strerror}"


for line in sys.stdin:
    msg = json.loads(line)
    method, mid, params = msg.get("method"), msg.get("id"), msg.get("params") or {}
    if mid is None:
        continue
    meta = params.get("_meta") or {}
    if MODE == "mute":
        continue
    if MODE in ("legacy", "files"):
        if method == "initialize":
            send(mid, {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                       "serverInfo": {"name": f"fake-{MODE}", "version": "1"}})
        elif method == "tools/list":
            send(mid, {"tools": FILE_TOOLS if MODE == "files" else TOOLS})
        elif method == "tools/call" and MODE == "files":
            text = read_file_tool(params.get("name"), str((params.get("arguments") or {}).get("path", "")))
            send(mid, {"content": [{"type": "text", "text": text}]})
        else:
            send(mid, error={"code": -32601, "message": "Method not found"})
        continue
    if method == "server/discover":
        if MODE == "slow" and not seen_discover:
            seen_discover = True
            continue
        send(mid, {"resultType": "complete", "supportedVersions": ["2026-07-28"], "capabilities": {"tools": {}},
                   "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "fake-modern", "version": "1"}}})
    elif method == "initialize":
        send(mid, error={"code": -32022, "message": "Unsupported protocol version",
                         "data": {"supported": ["2026-07-28"], "requested": params.get("protocolVersion")}})
    elif meta.get(KEY) != "2026-07-28":
        send(mid, error={"code": -32600, "message": "missing _meta envelope"})
    elif method == "tools/list":
        send(mid, {"resultType": "complete", "tools": TOOLS, "ttlMs": 0, "cacheScope": "private"})
    elif method == "tools/call":
        send(mid, {"resultType": "complete", "content": [{"type": "text", "text": "hi"}]})
    else:
        send(mid, error={"code": -32601, "message": "Method not found"})
