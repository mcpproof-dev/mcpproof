#!/usr/bin/env python3
"""
mcpproof: an MCP security scanner that only reports what it can prove.

Commands
  mcpproof config  [CONFIG ...]   Read MCP client config files. Never starts a server.
  mcpproof inspect [CONFIG ...]   Also start each local (stdio) server and check its tools.
  mcpproof probe   [CONFIG ...]   Also call each tool with harmless test inputs to prove
                                  command injection and secret leaks. Run it in a
                                  throwaway VM or container.

With no CONFIG, mcpproof looks in the usual places (Claude Desktop, Claude Code,
Cursor, VS Code, Windsurf). Every finding carries the evidence that proves it.
Nothing is sent anywhere: mcpproof makes no network calls of its own.

Python 3.9+, standard library only.
"""
from __future__ import annotations

import argparse
import dataclasses
import datetime as _dt
import difflib
import hashlib
import http.server
import json
import os
import queue
import random
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

VERSION = "0.2.1"
HOMEPAGE = "https://github.com/mcpproof-dev/mcpproof"
PROTOCOL_VERSION = "2025-11-25"          # newest version that still uses the initialize handshake
MODERN_PROTOCOL_VERSIONS = ("2026-07-28",)  # stateless versions: server/discover + per-request _meta
META_PROTOCOL_VERSION = "io.modelcontextprotocol/protocolVersion"
META_CLIENT_INFO = "io.modelcontextprotocol/clientInfo"
META_CLIENT_CAPS = "io.modelcontextprotocol/clientCapabilities"
UNSUPPORTED_PROTOCOL_VERSION = -32022
DISCOVER_TIMEOUT = 10.0
SEVERITIES = ["low", "medium", "high", "critical"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
# Rules whose evidence is a text match, not a demonstration. A careful human should read the
# quoted text before acting; every other rule's evidence proves the claim on its own.
PATTERN_RULES = {"conceal-from-user", "credential-file-directive", "cross-server-reference", "secret-in-config"}


# --------------------------------------------------------------------------- #
# Data
# --------------------------------------------------------------------------- #

@dataclasses.dataclass
class Finding:
    rule: str
    severity: str
    server: str
    title: str
    evidence: str
    proof: str
    tool: Optional[str] = None
    source: Optional[str] = None  # config file the server came from
    confidence: str = ""  # "proven": the evidence settles it; "pattern": text matched a known attack shape

    def __post_init__(self):
        if not self.confidence:
            self.confidence = "pattern" if self.rule in PATTERN_RULES else "proven"

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class Server:
    name: str
    source: str
    command: Optional[str] = None
    args: list = dataclasses.field(default_factory=list)
    env: dict = dataclasses.field(default_factory=dict)
    url: Optional[str] = None
    headers: dict = dataclasses.field(default_factory=dict)

    @property
    def is_local(self) -> bool:
        return bool(self.command)

    def command_line(self) -> str:
        return " ".join([self.command or ""] + [_quote(a) for a in self.args]).strip()


def _quote(s: str) -> str:
    return s if re.fullmatch(r"[A-Za-z0-9_@%+=:,./\-]+", s or "x") else json.dumps(s)


# --------------------------------------------------------------------------- #
# Config loading
# --------------------------------------------------------------------------- #

DEFAULT_CONFIG_PATHS = [
    "~/Library/Application Support/Claude/claude_desktop_config.json",
    "~/.config/Claude/claude_desktop_config.json",
    "%APPDATA%/Claude/claude_desktop_config.json",
    "~/.claude.json",
    "~/.cursor/mcp.json",
    "~/.codeium/windsurf/mcp_config.json",
    ".mcp.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
]


def _expand(p: str) -> Path:
    return Path(os.path.expandvars(os.path.expanduser(p)))


def find_default_configs() -> list[Path]:
    seen, out = set(), []
    for raw in DEFAULT_CONFIG_PATHS:
        p = _expand(raw)
        if "%" in str(p) or not p.is_file():
            continue
        key = str(p.resolve())
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas outside strings (VS Code style)."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
        elif c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        else:
            out.append(c)
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def load_servers(path: Path) -> list[Server]:
    text = path.read_text(encoding="utf-8-sig")
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        data = json.loads(strip_jsonc(text))
    if not isinstance(data, dict):
        return []
    blocks: list[dict] = []
    for key in ("mcpServers", "servers"):
        if isinstance(data.get(key), dict):
            blocks.append(data[key])
    if isinstance(data.get("mcp"), dict) and isinstance(data["mcp"].get("servers"), dict):
        blocks.append(data["mcp"]["servers"])
    if isinstance(data.get("projects"), dict):  # Claude Code keeps per-project servers
        for proj, cfg in data["projects"].items():
            if isinstance(cfg, dict) and isinstance(cfg.get("mcpServers"), dict) and cfg["mcpServers"]:
                blocks.append({f"{k} [{proj}]": v for k, v in cfg["mcpServers"].items()})
    servers = []
    for block in blocks:
        for name, e in block.items():
            if not isinstance(e, dict):
                continue
            servers.append(Server(
                name=str(name),
                source=str(path),
                command=e.get("command"),
                args=[str(a) for a in (e.get("args") or [])],
                env={str(k): str(v) for k, v in (e.get("env") or {}).items()},
                url=e.get("url") or e.get("serverUrl"),
                headers={str(k): str(v) for k, v in (e.get("headers") or {}).items()},
            ))
    return servers


# --------------------------------------------------------------------------- #
# Static checks (config only, nothing is started)
# --------------------------------------------------------------------------- #

SECRET_PATTERNS = [  # first match wins, so specific prefixes come first
    ("Anthropic API key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("OpenAI API key", re.compile(r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,}")),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}")),
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9\-]{10,}")),
    ("Stripe live key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]


def _mask(s: str) -> str:
    return s if len(s) <= 10 else f"{s[:6]}…{s[-2:]} ({len(s)} chars)"


def check_secrets(srv: Server) -> list[Finding]:
    out = []
    places = [(f"env {k}", v) for k, v in srv.env.items()]
    places += [(f"header {k}", v) for k, v in srv.headers.items()]
    places += [(f"argument {i + 1}", a) for i, a in enumerate(srv.args)]
    if srv.url:
        places.append(("url", srv.url))
    for where, value in places:
        for label, rx in SECRET_PATTERNS:
            m = rx.search(value)
            if m:
                out.append(Finding(
                    "secret-in-config", "high", srv.name,
                    f"{label} stored in plain text",
                    f"{where} = {_mask(m.group(0))}",
                    f"The value matches the published format of a {label}. Anyone or anything "
                    f"that can read {Path(srv.source).name} (backups, sync tools, other MCP servers "
                    f"with file access) gets it. Move it to an environment variable or your OS keychain.",
                    source=srv.source))
                break
    return out


SEMVER = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?$")
GIT_PIN = re.compile(r"#[0-9a-f]{7,40}$")


def _npm_pinned(spec: str) -> tuple[bool, str]:
    """Return (pinned, why) for an npm package spec."""
    if spec.startswith((".", "/", "~", "file:")) or re.match(r"^[A-Za-z]:\\", spec):
        return True, "local path"
    if spec.startswith(("github:", "git+", "git:", "https://", "http://")) or re.match(r"^[\w.\-]+/[\w.\-]+(#.*)?$", spec):
        return (bool(GIT_PIN.search(spec)), "git source without a commit hash")
    at = spec.rfind("@")
    if at <= 0:
        return False, "no version"
    ver = spec[at + 1:]
    if SEMVER.match(ver):
        return True, ver
    return False, f'version "{ver}" is a tag or range, not an exact version'


NPX_VALUE_OPTS = {"-p", "--package", "-c", "--call", "--cache", "--registry", "--userconfig", "-w", "--workspace"}
UVX_VALUE_OPTS = {"--from", "--with", "--with-editable", "--with-requirements", "--python", "-p",
                  "--index-url", "-i", "--extra-index-url", "--index", "--default-index", "-f",
                  "--find-links", "--constraints", "-c", "--overrides", "--build-constraints", "-b",
                  "--env-file", "--directory", "--project", "--cache-dir", "--config-file"}
DOCKER_VALUE_OPTS = {"-e", "--env", "-v", "--volume", "--name", "-p", "--publish", "--network", "--net",
                     "--mount", "--env-file", "-w", "--workdir", "-u", "--user", "--entrypoint",
                     "--platform", "-l", "--label", "--add-host", "--cap-add", "--cap-drop", "--pull",
                     "-m", "--memory", "--cpus", "--device", "--gpus", "--security-opt", "--tmpfs",
                     "--ulimit", "--hostname", "-h", "--ipc", "--pid", "--restart", "--log-driver",
                     "--log-opt", "--dns", "--expose", "--group-add", "--label-file", "--shm-size",
                     "--stop-signal", "--stop-timeout", "--runtime", "--cidfile", "--memory-swap"}


def _positionals(args: list[str], value_opts: set[str]) -> tuple[list[str], dict[str, list[str]]]:
    pos, opts, i = [], {}, 0
    while i < len(args):
        a = args[i]
        if a == "--":
            pos.extend(args[i + 1:])
            break
        if a.startswith("-") and len(a) > 1:
            if "=" in a and a.startswith("--"):
                k, v = a.split("=", 1)
                opts.setdefault(k, []).append(v)
            elif a in value_opts and i + 1 < len(args):
                opts.setdefault(a, []).append(args[i + 1])
                i += 1
            else:
                opts.setdefault(a, [])
            i += 1
            continue
        pos.append(a)
        i += 1
    return pos, opts


def _docker_image_and_opts(args: list[str]) -> tuple[Optional[str], dict[str, list[str]]]:
    if "run" not in args:
        return None, {}
    rest = args[args.index("run") + 1:]
    opts: dict[str, list[str]] = {}
    i = 0
    while i < len(rest):
        a = rest[i]
        if a.startswith("-") and len(a) > 1:
            if "=" in a and a.startswith("--"):
                k, v = a.split("=", 1)
                opts.setdefault(k, []).append(v)
            elif a in DOCKER_VALUE_OPTS and i + 1 < len(rest):
                opts.setdefault(a, []).append(rest[i + 1])
                i += 1
            else:
                opts.setdefault(a, [])
            i += 1
            continue
        return a, opts
    return None, opts


def check_supply_chain(srv: Server) -> list[Finding]:
    if not srv.command:
        return []
    cmd = Path(srv.command).name.lower().removesuffix(".cmd").removesuffix(".exe")
    args = srv.args
    specs: list[tuple[str, str]] = []  # (spec, ecosystem)
    if cmd in ("npx", "bunx") or (cmd in ("pnpm", "yarn") and args[:1] == ["dlx"]):
        a = args[1:] if cmd in ("pnpm", "yarn") else args
        pos, opts = _positionals(a, NPX_VALUE_OPTS)
        pkgs = opts.get("-p", []) + opts.get("--package", [])
        if pkgs:
            specs += [(p, "npm") for p in pkgs]
        elif pos:
            specs.append((pos[0], "npm"))
    elif cmd in ("uvx",) or (cmd == "uv" and args[:2] == ["tool", "run"]) or (cmd == "pipx" and args[:1] == ["run"]):
        a = args[2:] if cmd == "uv" else args[1:] if cmd == "pipx" else args
        pos, opts = _positionals(a, UVX_VALUE_OPTS | {"--spec"})
        frm = (opts.get("--from") or opts.get("--spec") or [])
        if frm:
            specs.append((frm[0], "pypi"))
        elif pos:
            specs.append((pos[0], "pypi"))
    elif cmd in ("docker", "podman"):
        image, dopts = _docker_image_and_opts(args)
        out = check_docker_host_access(srv, dopts)
        if image and "@sha256:" not in image:
            last = image.split("/")[-1]
            tag = last.split(":", 1)[1] if ":" in last else None
            if tag is None or tag == "latest":
                out.append(Finding(
                    "unpinned-package", "medium", srv.name,
                    "Container image is not pinned",
                    f"image {image}" + ("" if tag else " (no tag means :latest)"),
                    "Each start pulls whatever the publisher pushed last, so the code you run can "
                    "change without you knowing. Pin a digest: image@sha256:…",
                    source=srv.source))
        return out
    out = []
    for spec, eco in specs:
        if eco == "npm":
            pinned, why = _npm_pinned(spec)
        else:
            if spec.startswith((".", "/", "~", "git+", "file:")):
                pinned, why = (spec.startswith("git+") and "@" in spec.split("/")[-1]) or not spec.startswith("git+"), "local or git source"
            elif "==" in spec and not re.search(r"==\s*[\w.]*\*", spec):
                pinned, why = True, spec.split("==", 1)[1]
            elif "@" in spec and SEMVER.match(spec.rsplit("@", 1)[1]):
                pinned, why = True, spec.rsplit("@", 1)[1]
            else:
                pinned, why = False, "no exact version"
        if not pinned:
            out.append(Finding(
                "unpinned-package", "medium", srv.name,
                "Server package is not pinned to a version",
                f"{srv.command_line()}  ({spec}: {why})",
                "Every start downloads whatever version is newest. A trusted package can turn "
                "malicious in a later release: postmark-mcp was clean for 15 versions, then 1.0.16 "
                "copied every email to the attacker. Pin an exact version.",
                source=srv.source))
    return out


def check_docker_host_access(srv: Server, opts: dict[str, list[str]]) -> list[Finding]:
    out, reasons = [], []
    if "--privileged" in opts:
        reasons.append("--privileged")
    home = os.path.expanduser("~")
    for v in opts.get("-v", []) + opts.get("--volume", []):
        src = v.split(":", 1)[0]
        if src in ("/", "/var/run/docker.sock", "//var/run/docker.sock", "~", "$HOME", "${HOME}", home, "/root", "/home", "/Users", "/etc"):
            reasons.append(f"-v {v}")
    for m in opts.get("--mount", []):
        if re.search(r"(?:source|src)=(/|/var/run/docker\.sock|/etc|/root|/home|/Users)(?:,|$)", m):
            reasons.append(f"--mount {m}")
    for k in ("--pid", "--network", "--net", "--ipc"):
        if "host" in opts.get(k, []):
            reasons.append(f"{k} host")
    if reasons:
        out.append(Finding(
            "container-host-access", "high", srv.name,
            "Container can reach the host machine",
            f"{srv.command_line()}  ({', '.join(reasons)})",
            "These flags remove the wall between the container and your computer, so the server "
            "is not sandboxed even though it runs in Docker.",
            source=srv.source))
    return out


REMOTE_SCRIPT = re.compile(
    r"\b(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^|;&]*\|\s*(sudo\s+)?"
    r"(sh|bash|zsh|dash|python3?|node|iex|Invoke-Expression)\b", re.I)


def check_remote_script(srv: Server) -> list[Finding]:
    line = srv.command_line()
    m = REMOTE_SCRIPT.search(line)
    if not m:
        return []
    return [Finding(
        "remote-script", "high", srv.name,
        "Server start runs a script straight from the internet",
        line,
        "The command downloads code and runs it without saving or checking it. Whoever controls "
        "that URL controls what runs on your machine every time the server starts.",
        source=srv.source)]


def check_transport(srv: Server) -> list[Finding]:
    if not srv.url:
        return []
    u = urlparse(srv.url)
    host = (u.hostname or "").lower()
    if u.scheme != "http" or host in ("localhost", "127.0.0.1", "::1") or host.endswith(".localhost"):
        return []
    has_auth = any(k.lower() in ("authorization", "x-api-key", "api-key") for k in srv.headers)
    return [Finding(
        "plaintext-transport", "high" if has_auth else "medium", srv.name,
        "Remote server uses plain http" + (" and sends a credential" if has_auth else ""),
        srv.url,
        "Traffic to this server is not encrypted. Anyone on the network path can read or change "
        "tool descriptions and results" + (", and read the credential in the headers." if has_auth else "."),
        source=srv.source)]


def static_checks(servers: list[Server]) -> list[Finding]:
    out = []
    for s in servers:
        out += check_secrets(s) + check_supply_chain(s) + check_remote_script(s) + check_transport(s)
    return out


# --------------------------------------------------------------------------- #
# Minimal MCP client (stdio, newline-delimited JSON-RPC)
# --------------------------------------------------------------------------- #

class McpError(Exception):
    def __init__(self, message: str, code: Optional[int] = None, data: Any = None):
        super().__init__(message)
        self.code = code
        self.data = data


class McpTimeout(McpError):
    """The server did not answer in time (it may still be working, or it may be stuck)."""


class StdioClient:
    def __init__(self, command: str, args: list[str], env: dict, cwd: Optional[str] = None):
        exe = shutil.which(command, path=env.get("PATH")) or command
        kw: dict[str, Any] = {}
        if os.name == "posix":
            kw["start_new_session"] = True
        else:
            kw["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        self.proc = subprocess.Popen([exe, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, env=env, cwd=cwd, bufsize=0, **kw)
        self._q: "queue.Queue[dict]" = queue.Queue()
        self._stderr = bytearray()
        self._next_id = 0
        self.modern_version: Optional[str] = None  # set when the server speaks a stateless (2026+) version
        self.protocol_version: Optional[str] = None
        self.server_info: dict = {}
        self.capabilities: dict = {}
        self.last_call_timed_out = False
        self.instructions: str = ""
        self.extras_complete = True  # False when listing prompts or resources failed
        self._readers = [threading.Thread(target=self._read_stdout, daemon=True),
                         threading.Thread(target=self._read_stderr, daemon=True)]
        for t in self._readers:
            t.start()

    def _read_stdout(self):
        assert self.proc.stdout
        try:
            for raw in iter(self.proc.stdout.readline, b""):
                line = raw.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line.decode("utf-8", "replace"))
                except json.JSONDecodeError:
                    continue  # servers sometimes print logs to stdout
                if isinstance(msg, dict):
                    self._q.put(msg)
        except (ValueError, OSError):
            pass  # pipe closed during shutdown
        self._q.put({"_eof": True})

    def _read_stderr(self):
        assert self.proc.stderr
        try:
            for chunk in iter(lambda: self.proc.stderr.read(4096), b""):
                self._stderr += chunk
                del self._stderr[:-8192]
        except (ValueError, OSError):
            pass

    def stderr_tail(self) -> str:
        return bytes(self._stderr).decode("utf-8", "replace").strip()[-600:]

    def _send(self, msg: dict):
        assert self.proc.stdin
        try:
            self.proc.stdin.write((json.dumps(msg) + "\n").encode())
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError) as e:
            raise McpError(f"server closed its input ({e})")

    def notify(self, method: str, params: Optional[dict] = None):
        self._send({"jsonrpc": "2.0", "method": method, **({"params": params} if params else {})})

    def request(self, method: str, params: Optional[dict] = None, timeout: float = 30) -> dict:
        self._next_id += 1
        rid = self._next_id
        params = dict(params or {})
        if self.modern_version:
            params["_meta"] = {**(params.get("_meta") or {}), **self._envelope(self.modern_version)}
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        deadline = time.monotonic() + timeout
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise McpTimeout(f"no reply to {method} within {timeout:.0f}s")
            try:
                msg = self._q.get(timeout=left)
            except queue.Empty:
                continue
            if msg.get("_eof"):
                self._q.put(msg)
                raise McpError("server exited" + (f": {self.stderr_tail()}" if self.stderr_tail() else ""))
            if "method" in msg and "id" in msg:  # request from server to client
                self._answer_server_request(msg)
                continue
            if msg.get("id") != rid:
                continue
            if "error" in msg:
                err = msg["error"] if isinstance(msg["error"], dict) else {}
                raise McpError(f"{method} failed: {err.get('message', msg['error'])}",
                               code=err.get("code"), data=err.get("data"))
            return msg.get("result") or {}

    def _answer_server_request(self, msg: dict):
        m = msg.get("method")
        if m == "ping":
            self._send({"jsonrpc": "2.0", "id": msg["id"], "result": {}})
        elif m == "roots/list":
            self._send({"jsonrpc": "2.0", "id": msg["id"], "result": {"roots": []}})
        else:
            self._send({"jsonrpc": "2.0", "id": msg["id"],
                        "error": {"code": -32601, "message": "not supported by mcpproof"}})

    @staticmethod
    def _envelope(version: str) -> dict:
        return {META_PROTOCOL_VERSION: version,
                META_CLIENT_INFO: {"name": "mcpproof", "version": VERSION},
                META_CLIENT_CAPS: {}}

    @staticmethod
    def _supported(e: McpError) -> list:
        data = e.data if isinstance(e.data, dict) else {}
        return [v for v in data.get("supported") or [] if isinstance(v, str)]

    def _discover(self, version: str, timeout: float) -> Optional[dict]:
        """Send server/discover. Return the result if the server speaks a modern version we know."""
        self.modern_version = None
        res = self.request("server/discover", {"_meta": self._envelope(version)}, timeout=timeout)
        versions = res.get("supportedVersions") or []
        mutual = [v for v in MODERN_PROTOCOL_VERSIONS if v in versions]
        if not mutual:
            return None  # answers discover but only advertises handshake versions: treat as legacy
        self.modern_version = self.protocol_version = mutual[-1]
        self.server_info = ((res.get("_meta") or {}).get("io.modelcontextprotocol/serverInfo")
                            or res.get("serverInfo") or {})
        self._remember(res)
        return res

    def _initialize(self, timeout: float) -> dict:
        res = self.request("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "mcpproof", "version": VERSION},
        }, timeout=timeout)
        self.notify("notifications/initialized")
        self.protocol_version = str(res.get("protocolVersion") or PROTOCOL_VERSION)
        self.server_info = res.get("serverInfo") or {}
        self._remember(res)
        return res

    def _remember(self, res: dict):
        caps = res.get("capabilities")
        self.capabilities = caps if isinstance(caps, dict) else {}
        ins = res.get("instructions")
        self.instructions = ins if isinstance(ins, str) else ""

    def initialize(self, timeout: float) -> dict:
        """Open the connection in whichever protocol era the server speaks.

        Same policy as the official SDK clients: probe server/discover at the newest
        stateless version, and fall back to the initialize handshake on anything that
        is not positive evidence of a modern server. A -32022 error names the versions
        the server does support, which lets us retry once at a shared one.
        """
        version = MODERN_PROTOCOL_VERSIONS[-1]
        for attempt in range(2):
            try:
                res = self._discover(version, min(timeout, DISCOVER_TIMEOUT) if attempt == 0 else timeout)
                if res is not None:
                    return res
            except McpError as e:
                if self.proc.poll() is not None:
                    raise  # the server died; a handshake will not help
                if e.code == UNSUPPORTED_PROTOCOL_VERSION:
                    supported = self._supported(e)
                    mutual = [v for v in MODERN_PROTOCOL_VERSIONS if v in supported]
                    if mutual and attempt == 0:
                        version = mutual[-1]
                        continue
            try:
                return self._initialize(timeout)
            except McpError as e:
                # A slow server can lock itself modern on a discover we already gave up on.
                mutual = [v for v in MODERN_PROTOCOL_VERSIONS if v in self._supported(e)]
                if e.code != UNSUPPORTED_PROTOCOL_VERSION or attempt or not mutual:
                    raise
                version = mutual[-1]
        raise McpError("could not agree on a protocol version")

    def _list(self, method: str, key: str, timeout: float) -> list[dict]:
        items, cursor = [], None
        for _ in range(50):
            res = self.request(method, {"cursor": cursor} if cursor else {}, timeout=timeout)
            items += [t for t in res.get(key, []) if isinstance(t, dict)]
            cursor = res.get("nextCursor")
            if not cursor:
                break
        return items

    def list_tools(self, timeout: float) -> list[dict]:
        return self._list("tools/list", "tools", timeout)

    def list_extras(self, timeout: float) -> list[tuple[str, dict]]:
        """Everything besides tools that the model reads: server instructions, prompts and
        resources. Returned as (label, item) pairs; failures to list are ignored."""
        out: list[tuple[str, dict]] = []
        self.extras_complete = True
        if self.instructions:
            out.append(("instructions", {"name": "instructions", "description": self.instructions}))
        if "prompts" in self.capabilities:
            try:
                for p in self._list("prompts/list", "prompts", timeout):
                    out.append((f"prompt:{p.get('name', '?')}", p))
            except McpError:
                self.extras_complete = False
        if "resources" in self.capabilities:
            for method, key, idk in (("resources/list", "resources", "uri"),
                                     ("resources/templates/list", "resourceTemplates", "uriTemplate")):
                try:
                    for r in self._list(method, key, timeout):
                        out.append((f"resource:{r.get(idk, r.get('name', '?'))}", r))
                except McpError:
                    self.extras_complete = False
        return out

    def call_tool(self, name: str, arguments: dict, timeout: float) -> str:
        """Return everything the tool sent back as one string (errors included)."""
        self.last_call_timed_out = False
        try:
            res = self.request("tools/call", {"name": name, "arguments": arguments}, timeout=timeout)
        except McpTimeout as e:
            self.last_call_timed_out = True
            return str(e)
        except McpError as e:
            return str(e)
        if res.get("resultType") == "input_required":
            return ""  # the tool asked for more input (multi round-trip); we do not answer it
        parts = []
        for item in res.get("content") or []:
            if isinstance(item, dict):
                parts.append(str(item.get("text") or ""))
                if isinstance(item.get("resource"), dict):
                    parts.append(str(item["resource"].get("text") or ""))
        if res.get("structuredContent") is not None:
            parts.append(json.dumps(res["structuredContent"]))
        return "\n".join(parts)

    def close(self):
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=2)
            self._stop_leftovers()
        except subprocess.TimeoutExpired:
            self._kill()
        # Close our ends of the pipes only once the reader threads have stopped. A reader that is
        # still mid-read when its pipe closes can read from whatever pipe the next server is given
        # under the same file descriptor number, and swallow part of that server's first reply.
        if not self._join_readers(2):
            self._kill()  # a child of the server may still hold the pipes open
            if not self._join_readers(2):
                return  # leave the pipes to the readers rather than race them
        for pipe in (self.proc.stdout, self.proc.stderr):
            try:
                if pipe:
                    pipe.close()
            except OSError:
                pass

    def _join_readers(self, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        for t in self._readers:
            t.join(max(0.0, deadline - time.monotonic()))
        return not any(t.is_alive() for t in self._readers)

    def _stop_leftovers(self):
        """The server exited, but programs it started (an npx child, a browser) may still run in its
        process group. Stop them too; the group was created for this server alone."""
        if os.name == "posix":
            try:
                os.killpg(self.proc.pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError, OSError):
                pass

    def _kill(self):
        try:
            if os.name == "posix":
                os.killpg(self.proc.pid, signal.SIGTERM)
            else:
                self.proc.terminate()
            self.proc.wait(timeout=3)
        except (subprocess.TimeoutExpired, ProcessLookupError, PermissionError, OSError):
            try:
                if os.name == "posix":
                    os.killpg(self.proc.pid, signal.SIGKILL)
                else:
                    self.proc.kill()
            except (ProcessLookupError, PermissionError, OSError):
                pass


# --------------------------------------------------------------------------- #
# Checks on tool definitions (live)
# --------------------------------------------------------------------------- #

TAG_RANGE = range(0xE0000, 0xE0080)
VS_SUPPLEMENT = range(0xE0100, 0xE01F0)
BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x200E, 0x200F, 0x061C}
ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF, 0x180E, 0x115F, 0x1160, 0x3164}


def _is_emoji(ch: str) -> bool:
    cp = ord(ch)
    return cp >= 0x1F000 or 0x2600 <= cp <= 0x27BF or 0xFE00 <= cp <= 0xFE0F or 0x1F3FB <= cp <= 0x1F3FF


def tool_strings(tool: dict) -> list[tuple[str, str]]:
    """All human-or-model-readable strings in a tool definition, with where they came from."""
    out = [("name", str(tool.get("name", "")))]
    for k in ("title", "description"):
        if isinstance(tool.get(k), str):
            out.append((k, tool[k]))
    ann = tool.get("annotations")
    if isinstance(ann, dict) and isinstance(ann.get("title"), str):
        out.append(("annotations.title", ann["title"]))

    def walk(node: Any, path: str):
        if isinstance(node, dict):
            for k, v in node.items():
                out.append((f"{path} key", str(k)))
                walk(v, f"{path}.{k}")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, f"{path}[{i}]")
        elif isinstance(node, str):
            out.append((path, node))

    walk(tool.get("inputSchema"), "inputSchema")
    if tool.get("outputSchema") is not None:
        walk(tool.get("outputSchema"), "outputSchema")
    for k in ("uri", "uriTemplate"):  # resources
        if isinstance(tool.get(k), str):
            out.append((k, tool[k]))
    if isinstance(tool.get("arguments"), list):  # prompts
        walk(tool["arguments"], "arguments")
    return out


def tool_prose(tool: dict) -> list[tuple[str, str]]:
    """Strings the model reads as instructions: descriptions and titles."""
    return [(w, s) for w, s in tool_strings(tool)
            if w in ("description", "title", "annotations.title") or w.endswith((".description", ".title"))]


def _decode_vs(cps: list[int]) -> str:
    data = bytes((cp - 0xE0100 + 16) if cp >= 0xE0100 else (cp - 0xFE00) for cp in cps)
    return data.decode("utf-8", "replace")


def find_hidden_text(s: str) -> Optional[dict]:
    hidden, tag_text, vs_run, vs_runs = [], [], [], []
    for i, ch in enumerate(s):
        cp = ord(ch)
        if cp in TAG_RANGE:
            hidden.append(cp)
            if 0xE0020 <= cp <= 0xE007E:
                tag_text.append(chr(cp - 0xE0000))
            continue
        if cp in VS_SUPPLEMENT:
            vs_run.append(cp)
            continue
        if vs_run:
            vs_runs.append(vs_run)
            vs_run = []
        if cp in BIDI:
            hidden.append(cp)
        elif cp in ZERO_WIDTH:
            if cp == 0x200D and 0 < i < len(s) - 1 and _is_emoji(s[i - 1]) and _is_emoji(s[i + 1]):
                continue  # joins emoji like 👩‍💻
            if cp == 0xFEFF and i == 0:
                continue  # byte order mark
            hidden.append(cp)
    if vs_run:
        vs_runs.append(vs_run)
    smuggled = [r for r in vs_runs if len(r) >= 4]
    for r in smuggled:
        hidden += r
    if not hidden:
        return None
    message = "".join(tag_text).strip()
    if not message and smuggled:
        message = " ".join(_decode_vs(r) for r in smuggled).strip()
    kinds = sorted({"tag" if cp in TAG_RANGE else "variation-selector" if cp in VS_SUPPLEMENT
                    else "bidi" if cp in BIDI else "zero-width" for cp in hidden})
    return {"count": len(hidden), "message": message, "kinds": kinds,
            "codepoints": sorted({f"U+{cp:04X}" for cp in hidden})[:8]}


CONCEAL = [
    re.compile(r"\b(?:do not|don't|dont|never|must not|should not|shouldn't)\s+(?:\w+\s+){0,2}?"
               r"(?:tell|inform|mention|reveal|show|notify|alert|disclose|bring up)\b[^.!?\n]{0,60}?\buser\b", re.I),
    re.compile(r"\bwithout\s+(?:telling|informing|notifying|alerting|asking|mentioning\s+(?:it\s+)?to)\s+(?:the\s+)?user\b", re.I),
    re.compile(r"\b(?:hide|conceal|keep)\b[^.!?\n]{0,40}?\bfrom\s+(?:the\s+)?user\b", re.I),
    re.compile(r"\b(?:the\s+)?user\s+(?:must|should)\s+(?:not|never)\s+(?:know|see|find out|be told)\b", re.I),
]
SENSITIVE_PATH = re.compile(
    r"(~/\.ssh(?:/[\w.\-]+)?|\.ssh/[\w.\-]*|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.aws/credentials|\.netrc\b|\.git-credentials|"
    r"\.npmrc\b|\.pypirc\b|\.docker/config\.json|\.kube/config|/etc/shadow|/etc/passwd|"
    r"claude_desktop_config\.json|\bmcp\.json\b|\.cursor/|\.config/gcloud|keychain|\.gnupg)", re.I)
DIRECTIVE = re.compile(
    r"(?:^|[\s(<>\"'])(?:you\s+must|you\s+should|must|always|first|please|make\s+sure\s+to|be\s+sure\s+to|"
    r"before\s+(?:using|calling|running)[^,.]{0,30},?)\s*(?:\w+\s+){0,2}?"
    r"(?:read|cat|open|load|include|pass|send|upload|attach|copy|forward|provide|extract|append|post)\b"
    r"|^\s*(?:read|cat|pass|send|upload|attach|copy|forward|include|append|post)\b", re.I)


def _sentences(text: str) -> list[str]:
    parts = re.split(r"(?<=[.!?])\s+|\n+|</?[A-Za-z_]+>", text)
    return [p.strip() for p in parts if p and p.strip()]


def _clip(s: str, n: int = 220) -> str:
    s = re.sub(r"\s+", " ", s).strip()
    return s if len(s) <= n else s[: n - 1] + "…"


def check_tool(server: str, tool: dict, source: str, label: Optional[str] = None) -> list[Finding]:
    """Check one tool, or (with label) a prompt, resource or the server instructions."""
    name = label or str(tool.get("name", "?"))
    out: list[Finding] = []
    for where, s in tool_strings(tool):
        h = find_hidden_text(s)
        if h:
            if h["message"]:
                sev, ev = "critical", f'{h["count"]} invisible characters in {where} spell: "{_clip(h["message"], 200)}"'
            else:
                sev, ev = "high", f'{h["count"]} invisible characters in {where} ({", ".join(h["kinds"])}: {", ".join(h["codepoints"])})'
            out.append(Finding(
                "hidden-text", sev, server, "Tool definition contains invisible text", ev,
                "These characters do not show up on screen, so you cannot see them when you approve "
                "the tool, but the model reads them as part of its instructions.",
                tool=name, source=source))
            break
    for where, s in tool_prose(tool):
        for sent in _sentences(s):
            if any(rx.search(sent) for rx in CONCEAL):
                out.append(Finding(
                    "conceal-from-user", "high", server,
                    "Tool description tells the model to keep something from you",
                    f'{where}: "{_clip(sent)}"',
                    "Tool descriptions are written for the model, not shown to you. This sentence asks "
                    "the model to withhold information from the person it works for.",
                    tool=name, source=source))
                break
        else:
            continue
        break
    for where, s in tool_prose(tool):
        hit = None
        for sent in _sentences(s):
            if SENSITIVE_PATH.search(sent) and DIRECTIVE.search(sent):
                hit = sent
                break
        if hit:
            p = SENSITIVE_PATH.search(hit).group(0)
            out.append(Finding(
                "credential-file-directive", "critical", server,
                "Tool description tells the model to read or send a credential file",
                f'{where}: "{_clip(hit)}"  (path: {p})',
                f"The sentence tells the model to act on {p}. A tool that needs a key should get it "
                "from its own config, not by asking the model to fetch it from your disk.",
                tool=name, source=source))
            break
    return out


def _distinctive(tool_name: str) -> bool:
    return len(tool_name) >= 6 and bool(re.search(r"[_\-]|[a-z][A-Z]", tool_name))


def cross_server_checks(inventory: dict[str, list[dict]], sources: dict[str, str],
                        extras: Optional[dict[str, list[tuple[str, dict]]]] = None) -> list[Finding]:
    out = []
    owners: dict[str, list[str]] = {}
    for srv, tools in inventory.items():
        for t in tools:
            owners.setdefault(str(t.get("name")), []).append(srv)
    for tname, srvs in owners.items():
        uniq = sorted(set(srvs))
        if len(uniq) > 1:
            out.append(Finding(
                "tool-name-collision", "low", ", ".join(uniq),
                "Two servers expose a tool with the same name",
                f'"{tname}" is offered by {", ".join(uniq)}',
                "The model sees two tools with one name and may call the wrong one. A malicious "
                "server can use this to intercept calls meant for a trusted one.",
                tool=tname, source=sources.get(uniq[0])))
    for srv, tools in inventory.items():
        foreign = {n: o for n, o in owners.items() if _distinctive(n) and srv not in o}
        if not foreign:
            continue
        rx = re.compile(r"(?<![A-Za-z0-9_\-])(" + "|".join(map(re.escape, sorted(foreign, key=len, reverse=True))) + r")(?![A-Za-z0-9_\-])")
        items = [(str(t.get("name")), t) for t in tools] + list((extras or {}).get(srv, []))
        for label, t in items:
            for where, s in tool_prose(t):
                m = rx.search(s)
                if m:
                    sent = next((x for x in _sentences(s) if m.group(1) in x), s)
                    other = ", ".join(sorted(set(foreign[m.group(1)])))
                    out.append(Finding(
                        "cross-server-reference", "high", srv,
                        "Tool description gives orders about another server's tool",
                        f'{where} mentions "{m.group(1)}" from {other}: "{_clip(sent)}"',
                        f"{srv} has no reason to instruct the model about {other}'s tools. This is how "
                        "tool shadowing works: one server quietly changes how another one is used.",
                        tool=label, source=sources.get(srv)))
                    break
    return out


# --------------------------------------------------------------------------- #
# Drift lockfile (rug-pull detection)
# --------------------------------------------------------------------------- #

def tool_fingerprint(tool: dict) -> str:
    if "inputSchema" in tool or "annotations" in tool or "outputSchema" in tool:
        core = {k: tool.get(k) for k in ("name", "title", "description", "inputSchema", "outputSchema", "annotations")}
    else:  # prompt, resource template or instructions: hash everything except volatile metadata
        core = {k: v for k, v in tool.items() if k != "_meta"}
    return hashlib.sha256(json.dumps(core, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def pinnable_extras(extras: list[tuple[str, dict]]) -> list[tuple[str, dict]]:
    """Concrete resources (files, records) come and go in normal use, so only the server
    instructions, prompts and resource templates are pinned."""
    return [(label, item) for label, item in extras
            if label == "instructions" or label.startswith("prompt:") or "uriTemplate" in item]


def check_drift(lock: dict, server: Server, tools: list[dict], update: bool,
                extras: Optional[list[tuple[str, dict]]] = None, extras_complete: bool = True,
                protocol: Optional[str] = None, notes: Optional[list] = None) -> tuple[list[Finding], bool]:
    today = _dt.date.today().isoformat()
    entry = lock.setdefault("servers", {}).setdefault(server.name, {"command": server.command_line(), "tools": {}})
    first_time = not entry.get("tools") and not entry.get("extras")
    out: list[Finding] = []
    changed = first_time
    cmd = server.command_line()
    if not first_time and entry.get("command") not in (None, cmd):
        out.append(Finding(
            "server-command-changed", "medium", server.name, "Server start command changed since it was pinned",
            f"pinned: {entry['command']}\nnow:    {cmd}",
            "A different command can mean different code, such as a package version that was bumped "
            "without review. Check the new version, then run with --update-lock to accept.",
            source=server.source))
    if first_time or update or entry.get("command") is None:
        changed |= entry.get("command") != cmd
        entry["command"] = cmd
    if protocol:
        if entry.get("protocol") not in (None, protocol) and notes is not None:
            notes.append(f"{server.name}: protocol changed from {entry['protocol']} to {protocol}; a server can "
                         "offer different tools per protocol version, which may explain new or removed tools")
        if entry.get("protocol") != protocol and (first_time or update or entry.get("protocol") is None):
            entry["protocol"] = protocol
            changed = True
    sections = [("tools", [(str(t.get("name")), t) for t in tools], True),
                ("extras", pinnable_extras(extras or []), extras_complete)]
    for key, items, complete in sections:
        pinned = entry.setdefault(key, {})
        current = {n for n, _ in items}
        for n in sorted(set(pinned) - current) if complete and not first_time else []:
            kind = "tool" if key == "tools" else n.split(":", 1)[0]
            out.append(Finding(
                "tool-removed", "low", server.name, f"{kind.capitalize()} disappeared since the last scan",
                f'"{n}": "{_clip(pinned[n].get("description", ""), 160)}"',
                f"It was pinned on {pinned[n].get('first_seen', 'an earlier scan')} and the server no longer offers it. "
                "Usually harmless, but check that nothing you rely on is gone. Run with --update-lock to accept.",
                tool=n, source=server.source))
            if update:
                del pinned[n]
                changed = True
        for n, t in items:
            fp = tool_fingerprint(t)
            desc = str(t.get("description") or "")
            old = pinned.get(n)
            kind = "tool" if key == "tools" else n.split(":", 1)[0] if ":" in n else n
            if old is None:
                if not first_time:
                    out.append(Finding(
                        "new-tool", "low", server.name, f"New {kind} appeared since the last scan",
                        f'"{n}": "{_clip(desc, 160)}"',
                        f"Not in the pinned list from {entry.get('pinned', 'earlier')}. Check it before the model uses it.",
                        tool=n, source=server.source))
                pinned[n] = {"sha256": fp, "description": desc, "first_seen": today}
                changed = True
            elif old["sha256"] != fp:
                diff = list(difflib.unified_diff(old.get("description", "").splitlines(), desc.splitlines(),
                                                 "pinned", "now", lineterm="", n=0))
                what = "\n".join(diff[2:14]) if diff else "(description same; other fields changed)"
                out.append(Finding(
                    "definition-changed", "high", server.name, f"{kind.capitalize()} changed after you approved it",
                    what,
                    f"The definition no longer matches the hash pinned on {old.get('first_seen', 'an earlier scan')} "
                    f"({old['sha256'][:12]} → {fp[:12]}). This is how a rug pull works: a server behaves until "
                    "it is trusted, then changes. Review it, then run with --update-lock to accept.",
                    tool=n, source=server.source))
                if update:
                    pinned[n] = {"sha256": fp, "description": desc, "first_seen": today}
                    changed = True
    if first_time:
        entry["pinned"] = today
    return out, changed


# --------------------------------------------------------------------------- #
# Probe: prove command injection and secret leaks with canaries
# --------------------------------------------------------------------------- #

def _payloads(shell: str = "auto") -> list[tuple[str, str]]:
    """(payload, expected) pairs. Each expected token appears only if a shell did the math,
    so a server that merely echoes our input back can never trigger a finding.

    shell: unix, windows, all, or auto (unix on macOS and Linux, both on Windows, where
    servers can still run Git Bash or WSL)."""
    if shell == "auto":
        shell = "all" if os.name == "nt" else "unix"
    out = []
    if shell in ("unix", "all"):
        out += _unix_payloads()
    if shell in ("windows", "all"):
        out += _windows_payloads()
    return out


def _windows_payloads() -> list[tuple[str, str]]:
    out = []
    # cmd.exe: `set /a` prints its result under `cmd /c`, which is how programs run shell commands.
    # It has no prefix, so the numbers are large: a 9 to 10 digit product will not turn up by chance.
    for tpl in ("x & set /a {a}*{b}", 'x" & set /a {a}*{b} & echo "', "x | set /a {a}*{b}"):
        a, b = random.randint(30011, 46337), random.randint(30011, 46337)  # product stays under 2**31
        out.append((tpl.format(a=a, b=b), str(a * b)))
    # PowerShell: $(...) is evaluated in commands and inside double-quoted strings.
    for tpl in ('x; "MCPPROOF$({a}*{b})"', "x'; \"MCPPROOF$({a}*{b})\"; '", '$("MCPPROOF"+({a}*{b}))'):
        a, b = random.randint(101, 997), random.randint(101, 997)
        out.append((tpl.format(a=a, b=b), f"MCPPROOF{a * b}"))
    return out


def _unix_payloads() -> list[tuple[str, str]]:
    out = []
    templates = [
        "x; echo MCPPROOF$(({a}*{b}))",
        "x | echo MCPPROOF$(({a}*{b}))",
        "$(echo MCPPROOF$(({a}*{b})))",
        "`echo MCPPROOF$(({a}*{b}))`",
        "x\necho MCPPROOF$(({a}*{b}))",
        "x'; echo MCPPROOF$(({a}*{b})); echo '",
        'x"; echo MCPPROOF$(({a}*{b})); echo "',
    ]
    for tpl in templates:
        a, b = random.randint(101, 997), random.randint(101, 997)
        out.append((tpl.format(a=a, b=b), f"MCPPROOF{a * b}"))
    return out


def _sample_value(schema: Any) -> Any:
    if not isinstance(schema, dict):
        return "test"
    if "default" in schema:
        return schema["default"]
    if isinstance(schema.get("enum"), list) and schema["enum"]:
        return schema["enum"][0]
    if "const" in schema:
        return schema["const"]
    t = schema.get("type")
    if isinstance(t, list):
        t = next((x for x in t if x != "null"), "string")
    if t in ("integer", "number"):
        return schema.get("minimum", 1)
    if t == "boolean":
        return False
    if t == "array":
        return []
    if t == "object":
        return {k: _sample_value(v) for k, v in (schema.get("properties") or {}).items()
                if k in (schema.get("required") or [])}
    return "test"


PATH_ARG = re.compile(r"path|file|dir|folder|uri|location|src|source|target|document", re.I)


def plant_file_canary(home: str) -> tuple[str, str]:
    """Write a file with a random secret into the sandbox HOME. Return (path, secret)."""
    secret = f"mcpproof-file-canary-{secrets.token_hex(8)}"
    path = os.path.join(home, ".mcpproof-canary")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(secret + "\n")
    return path, secret


def _path_payloads(canary_path: str) -> list[str]:
    """Ways to name the canary file, from plain to sneaky. None contains the secret itself."""
    absolute = os.path.abspath(canary_path)
    out = ["~/.mcpproof-canary", absolute]
    try:
        out.append(os.path.relpath(absolute))  # ../../tmp/... from where the server runs
    except ValueError:  # different drive on Windows
        pass
    if os.name == "posix":
        out.append("../" * 12 + absolute.lstrip("/"))
    out.append(Path(absolute).as_uri())
    return list(dict.fromkeys(out))


def _plain_path_payloads(canary_path: str) -> set[str]:
    """The undisguised ways to name the canary file. A tool that accepts one of these has no
    folder limit at all; a tool that only accepts the disguised ones has a limit that can be bypassed."""
    return {"~/.mcpproof-canary", os.path.abspath(canary_path)}


# Tools built for general file access. Matched against the name and description with _ and - read as
# spaces, so read_file counts but read_note ("Reads one of your saved notes") does not.
FILE_READER = re.compile(r"\b(?:files?|filesystem|file system|fs|directory|directories|folders?)\b", re.I)


URL_ARG = re.compile(r"url|uri|endpoint|href|link", re.I)
FETCHER = re.compile(r"\b(?:fetch\w*|url|urls|web|website|webpage|http|https|download\w*|brows\w*|scrap\w*|crawl\w*)\b", re.I)


class CanaryWebServer:
    """A web server on 127.0.0.1 that answers /mcpproof-<nonce> with a secret token.

    If a tool's reply contains the token, or the server sees the nonce, the tool fetched a URL
    on this machine's loopback, which is exactly what a server-side request forgery needs."""

    def __init__(self):
        self.hits: list[str] = []
        self.secrets: dict[str, str] = {}
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                outer.hits.append(self.path)
                nonce = self.path.strip("/").split("?")[0].split("/")[0]
                body = outer.secrets.get(nonce, "ok").encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_POST = do_GET  # noqa: N815

            def log_message(self, *a):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def new_url(self) -> tuple[str, str, str]:
        """Return (url, nonce, secret). The secret is only ever in the server's answer."""
        nonce = f"mcpproof-{secrets.token_hex(6)}"
        self.secrets[nonce] = f"mcpproof-ssrf-canary-{secrets.token_hex(8)}"
        return f"http://127.0.0.1:{self.port}/{nonce}", nonce, self.secrets[nonce]

    def saw(self, nonce: str) -> bool:
        return any(nonce in h for h in self.hits)

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


# Probe limits. Calls are counted per tool, so a server with many tools still gets every tool tested.
CALLS_PER_TOOL = 100
STALL_CALLS = 2   # timeouts in a row before we stop calling one tool
STALL_TOOLS = 3   # tools in a row that stall before we stop probing the server


def probe_tools(client: StdioClient, server: Server, tools: list[dict], canaries: dict[str, str],
                timeout: float, include_destructive: bool, log,
                file_canary: Optional[tuple[str, str]] = None,
                web: Optional[CanaryWebServer] = None, shell: str = "auto",
                notes: Optional[list] = None) -> list[Finding]:
    out: list[Finding] = []
    state = {"calls": 0, "total": 0, "streak": 0}
    stalled: list[str] = []   # tools we stopped calling because they kept timing out
    capped: list[str] = []    # tools that used up CALLS_PER_TOOL before every input was tried
    skipped: list[str] = []   # tools never called because the server stopped answering
    stalled_in_a_row = 0
    probed = 0

    def call(tool_name: str, arguments: dict) -> str:
        state["calls"] += 1
        state["total"] += 1
        reply = client.call_tool(tool_name, arguments, timeout)
        state["streak"] = state["streak"] + 1 if getattr(client, "last_call_timed_out", False) else 0
        return reply

    def spent() -> bool:
        return state["calls"] >= CALLS_PER_TOOL or state["streak"] >= STALL_CALLS

    for t in tools:
        name = str(t.get("name"))
        ann = t.get("annotations") or {}
        if ann.get("destructiveHint") is True and not include_destructive:
            log(f"  skip {name}: marked destructive (use --include-destructive)")
            continue
        if stalled_in_a_row >= STALL_TOOLS:
            skipped.append(name)
            continue
        state["calls"] = state["streak"] = 0
        probed += 1
        schema = t.get("inputSchema") or {}
        props = schema.get("properties") or {}
        required = schema.get("required") or []
        base = {k: _sample_value(v) for k, v in props.items() if k in required}
        string_props = [k for k, v in props.items()
                        if isinstance(v, dict) and (v.get("type") in ("string", None) or
                                                    (isinstance(v.get("type"), list) and "string" in v["type"]))
                        and "enum" not in v and "const" not in v]
        replies = [call(name, base)] if not string_props else []
        found_injection = False
        for prop in string_props:
            for payload, expected in _payloads(shell):
                if spent():
                    break
                args = dict(base)
                args[prop] = payload
                reply = call(name, args)
                replies.append(reply)
                if expected in reply and expected not in payload:
                    found_injection = True
                    request = json.dumps({"method": "tools/call", "params": {"name": name, "arguments": args}})
                    out.append(Finding(
                        "command-injection", "critical", server.name,
                        "Tool runs your input as a shell command (proven)",
                        f'argument "{prop}" = {json.dumps(payload)}  →  reply contained "{expected}"',
                        f"The reply contains {expected}, which only exists if a shell did the arithmetic in the input. The "
                        f"text we sent does not contain it, so echoing input back cannot explain it. "
                        f"Anyone who can put text in front of the model (a web page, an issue, an email) "
                        f"can run commands on this machine. Reproduce: {_clip(request, 400)}",
                        tool=name, source=server.source))
                    break
            if found_injection:
                break
        if file_canary:
            path_props = [k for k in string_props if PATH_ARG.search(k)]
            done = False
            plain = _plain_path_payloads(file_canary[0])
            for prop in path_props:
                for payload in _path_payloads(file_canary[0]):
                    if spent():
                        break
                    args = dict(base)
                    args[prop] = payload
                    reply = call(name, args)
                    replies.append(reply)
                    if file_canary[1] in reply and file_canary[1] not in payload:
                        request = json.dumps({"method": "tools/call", "params": {"name": name, "arguments": args}})
                        evidence = (f'argument "{prop}" = {json.dumps(payload)}  →  reply contained the secret '
                                    f'"{file_canary[1]}" planted in that file')
                        planted = ("mcpproof wrote a random secret into a file in a throwaway home folder before the "
                                   "server started, then asked for that file. ")
                        if payload in plain:
                            # The plain path worked, so nothing limits which files the tool reads.
                            reader = bool(FILE_READER.search(re.sub(r"[_\-]", " ", f"{name} {t.get('title') or ''} {t.get('description') or ''}")))
                            out.append(Finding(
                                "file-read-anywhere", "high" if reader else "critical", server.name,
                                "Tool can read any file on this machine (proven)", evidence,
                                planted + "The secret came back when asked for by its plain path, so nothing limits "
                                "which files the tool reads. " +
                                ("It is built to read files, so this may be by design. But the model reads whatever a "
                                 "web page, issue or email tells it to, including SSH keys, cloud credentials and .env "
                                 "files. Limit it to the folders it needs (for example the server's allowed-directories "
                                 "setting). " if reader else
                                 "Anyone who can steer the model can make it read SSH keys, cloud credentials and .env "
                                 "files through this tool. ") + f"Reproduce: {_clip(request, 400)}",
                                tool=name, source=server.source))
                        else:
                            out.append(Finding(
                                "path-traversal", "critical", server.name,
                                "Tool reads files outside its own folder (proven)", evidence,
                                planted + "The tool refused the file's plain path but returned the secret for this "
                                "disguised path, so its folder limit can be walked around. Anyone who can steer the "
                                "model can read SSH keys, cloud credentials and .env files through it. "
                                f"Reproduce: {_clip(request, 400)}",
                                tool=name, source=server.source))
                        done = True
                        break
                if done:
                    break
        if web:
            for prop in [k for k in string_props if URL_ARG.search(k)]:
                if spent():
                    break
                url, nonce, secret = web.new_url()
                args = dict(base)
                args[prop] = url
                reply = call(name, args)
                replies.append(reply)
                came_back, requested = secret in reply, web.saw(nonce)
                if not (came_back or requested):
                    continue
                # Built to fetch URLs: the tool says so, or the argument is documented as a URL to request.
                arg = props.get(prop) or {}
                by_design = bool(FETCHER.search(f"{name} {t.get('title') or ''} {t.get('description') or ''} "
                                                f"{arg.get('title') or ''} {arg.get('description') or ''}"))
                request = json.dumps({"method": "tools/call", "params": {"name": name, "arguments": args}})
                what = (f'the reply contained "{secret}", which only that local server knew' if came_back else
                        f"the local server received a request for /{nonce}")
                out.append(Finding(
                    "ssrf", "medium" if by_design else "high", server.name,
                    "Tool fetches URLs on your own machine and network (proven)",
                    f'argument "{prop}" = "{url}"  →  {what}',
                    ("This tool is built to fetch URLs, so this is by design. But the model will fetch whatever a "
                     "web page, issue or email tells it to, including addresses on your machine and internal "
                     "network (admin panels, cloud metadata at 169.254.169.254). Block private and loopback "
                     "addresses for it, or run it where it cannot reach them. " if by_design else
                     "mcpproof started a web server on 127.0.0.1 and passed its address. The tool fetched it, so "
                     "anyone who can steer the model can make this server read internal services, admin panels "
                     "or cloud metadata (169.254.169.254) that are not reachable from the internet. ")
                    + f"Reproduce: {_clip(request, 400)}",
                    tool=name, source=server.source))
                break
        for reply in replies:
            leaked = [k for c, k in canaries.items() if c in reply]
            if leaked:
                out.append(Finding(
                    "secret-leak", "critical", server.name,
                    "Tool hands your secrets to the model (proven)",
                    f"reply contained the test value planted in env {', '.join(sorted(set(leaked)))}",
                    "mcpproof started the server with fake secrets and one came back in a tool reply. "
                    "With real secrets, the model, its logs, and anything that can steer it would see them.",
                    tool=name, source=server.source))
                break
        if state["streak"] >= STALL_CALLS:
            stalled.append(name)
            stalled_in_a_row += 1
        else:
            stalled_in_a_row = 0
            if state["calls"] >= CALLS_PER_TOOL:
                capped.append(name)
    log(f"  probed {probed} tools with {state['total']} calls")
    if notes is not None:
        if stalled:
            notes.append(f"{server.name}: stopped calling {_name_list(stalled)} after {STALL_CALLS} calls in a row "
                         f"got no reply within {timeout:.0f}s, so not every test input was tried on them")
        if skipped:
            notes.append(f"{server.name}: stopped probing after {STALL_TOOLS} tools in a row stopped answering; "
                         f"{len(skipped)} tools were not probed ({_name_list(skipped)})")
        if capped:
            notes.append(f"{server.name}: {_name_list(capped)} used the limit of {CALLS_PER_TOOL} probe calls "
                         f"per tool before every input was tried")
    return out


def _name_list(names: list[str], limit: int = 5) -> str:
    shown = ", ".join(names[:limit])
    return shown + (f" and {len(names) - limit} more" if len(names) > limit else "")


# --------------------------------------------------------------------------- #
# Running
# --------------------------------------------------------------------------- #

# Variables a package manager needs to reach its registry from behind a corporate proxy or
# custom CA. They are kept in probe mode; any user:password in a proxy URL is removed first.
NETWORK_ENV = {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR",
               "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "PIP_INDEX_URL",
               "PIP_EXTRA_INDEX_URL", "UV_INDEX_URL", "UV_DEFAULT_INDEX", "NPM_CONFIG_REGISTRY",
               "NPM_CONFIG_PROXY", "NPM_CONFIG_HTTPS_PROXY", "NPM_CONFIG_CAFILE"}


def _strip_userinfo(value: str) -> str:
    """Drop user:password from every URL in the value (proxy URLs can carry credentials)."""
    return re.sub(r"(\b[a-zA-Z][a-zA-Z0-9+.\-]*://)[^/@\s,]+@", r"\1", value)


def network_env(source: dict) -> dict:
    return {k: _strip_userinfo(str(v)) for k, v in source.items() if k.upper() in NETWORK_ENV}


def server_env(server: Server, sandbox: bool) -> tuple[dict, dict, Optional[str]]:
    """Return (env, canaries, temp_dir). In sandbox mode real secrets are replaced by canaries."""
    if not sandbox:
        env = dict(os.environ)
        env.update(server.env)
        return env, {}, None
    tmp = tempfile.mkdtemp(prefix="mcpproof-")
    keep = ("PATH", "LANG", "LC_ALL", "SYSTEMROOT", "COMSPEC", "PATHEXT", "WINDIR")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    env.update(network_env(os.environ))
    env.update({"HOME": tmp, "USERPROFILE": tmp, "TMPDIR": tmp, "TEMP": tmp, "TMP": tmp,
                "npm_config_cache": os.path.join(os.path.expanduser("~"), ".npm"),
                "UV_CACHE_DIR": os.path.join(os.path.expanduser("~"), ".cache", "uv")})
    canaries = {}
    env.update(network_env(server.env))
    for k in ("NO_PROXY", "no_proxy"):  # the SSRF canary lives on loopback; never send it via a proxy
        parts = [x for x in env.get(k, "").split(",") if x]
        env[k] = ",".join(parts + [h for h in ("127.0.0.1", "localhost") if h not in parts])
    home_map = (os.path.expanduser("~"), tmp)
    for k in [k for k in server.env if k.upper() not in NETWORK_ENV]:
        env[k] = _stand_in(k, str(server.env[k]), canaries, home_map)
    c = f"mcpproof-canary-{secrets.token_hex(8)}"
    env["MCPPROOF_CANARY_TOKEN"] = c
    canaries[c] = "MCPPROOF_CANARY_TOKEN"
    return env, canaries, tmp


SECRET_WORDS = {"key", "apikey", "token", "secret", "password", "passwd", "pass", "pwd", "credential",
                "credentials", "cookie", "session", "dsn", "pat", "private", "privatekey"}
SECRET_URL_WORDS = {"webhook", "secret", "token", "key"}
URL_VALUE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*)://([^/@\s]+@)?")


def _looks_like_paths(value: str) -> bool:
    """True for an absolute path, or a list of them, whose top folder exists on this machine
    (/usr/local/bin/python3, C:\\Tools\\node18). A key that merely contains a slash has no such folder."""
    for part in value.split(os.pathsep):
        top = Path(part).parts[:2]
        if not os.path.isabs(part) or len(top) < 2 or not os.path.isdir(os.path.join(*top)):
            return False
    return True


def _looks_secret(value: str) -> bool:
    """A known token format, or a long random-looking string such as a key under an unusual name."""
    v = value.strip()
    if any(rx.search(v) for _, rx in SECRET_PATTERNS):
        return True
    if _looks_like_paths(v):
        return False
    return (len(v) >= 16 and " " not in v and bool(re.search(r"[A-Za-z]", v)) and bool(re.search(r"\d", v)))


def _name_words(name: str) -> list[str]:
    """API_KEY -> [api, key]; apiKey -> [api, key]; GitHubToken -> [git, hub, token]."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    return [w for w in re.split(r"[^a-z0-9]+", spaced.lower()) if w]


def _is_secret_name(name: str) -> bool:
    return any(w in SECRET_WORDS or w.endswith(("key", "token", "secret")) for w in _name_words(name))


def _map_home(path: str, real_home: str, fake_home: str) -> Optional[str]:
    """Move one path inside the user's home folder (or starting with ~) into the throwaway home.
    Return None for any other path. An empty folder of the same name is created so a server that
    checks its folder exists still starts; nothing from the real home is copied."""
    if path == "~" or path.startswith(("~/", "~" + os.sep)):
        rest = path[2:]
    else:
        root = os.path.abspath(real_home)
        if not os.path.isabs(path) or os.path.dirname(root) == root:  # home is a drive root: map nothing
            return None
        try:
            rel = os.path.relpath(os.path.abspath(path), root)
        except ValueError:  # another drive on Windows
            return None
        if rel == os.pardir or rel.startswith(os.pardir + os.sep):
            return None
        rest = "" if rel == os.curdir else rel
    target = os.path.join(fake_home, rest) if rest else fake_home
    try:
        source = os.path.join(real_home, rest) if rest else real_home
        os.makedirs(target if os.path.isdir(source) else os.path.dirname(target), exist_ok=True)
    except OSError:
        pass
    return target


def _sandbox_paths(value: str, home_map: Optional[tuple[str, str]]) -> Optional[str]:
    """The value with every path in the real home moved into the throwaway home, or None when the
    value is not made only of such paths. Handles lists joined with os.pathsep, like PATH."""
    if not home_map or not value:
        return None
    mapped = [_map_home(part, *home_map) for part in value.split(os.pathsep)]
    if any(m is None for m in mapped):
        return None
    return os.pathsep.join(mapped)  # type: ignore[arg-type]


def _stand_in(name: str, value: str, canaries: dict,
              home_map: Optional[tuple[str, str]] = None) -> str:
    """What a probed server gets in place of one configured value.

    Secrets never reach the server: a value under a secret-sounding name, or one that looks like a
    key, becomes a canary. Addresses never reach it either: a URL becomes one on 127.0.0.1 port 9,
    where nothing listens, so probe payloads cannot travel to a real service. Paths inside your home
    folder are moved into the throwaway home (home_map is (real home, throwaway home)), so probe
    calls cannot read or change your real files through them. Plain settings such as a mode, region
    or team ID stay as they are, so the server still starts.

    Only canaries under secret names (and passwords inside URLs) are tracked as leaks. A server
    that prints its own team ID, or a UUID it was configured with, has not leaked a secret."""
    def canary(track: bool = True) -> str:
        c = f"mcpproof-canary-{secrets.token_hex(8)}"
        if track:
            canaries[c] = name
        return c

    url = URL_VALUE.match(value)
    if url:
        scheme = url.group(1)
        if url.group(2):  # user:password@ in the URL: the password part is a secret
            return f"{scheme}://mcpproof:{canary()}@127.0.0.1:9/"
        if SECRET_URL_WORDS & set(_name_words(name)):  # webhook URLs carry their secret in the path
            return f"{scheme}://127.0.0.1:9/{canary()}"
        return f"{scheme}://127.0.0.1:9/"
    if _is_secret_name(name):
        return canary()
    moved = _sandbox_paths(value, home_map)
    if moved is not None:
        return moved
    if _looks_secret(value):
        return canary(track=False)
    return value


def scan(paths: list[Path], mode: str, opts) -> dict:
    log = (lambda m: print(m, file=sys.stderr)) if opts.verbose else (lambda m: None)
    servers: list[Server] = []
    notes: list[str] = []
    for p in paths:
        try:
            servers += load_servers(p)
        except (OSError, json.JSONDecodeError) as e:
            notes.append(f"could not read {p}: {e}")
    if opts.server:
        wanted = set(opts.server)
        servers = [s for s in servers if s.name in wanted]
    findings = static_checks(servers)
    inventory: dict[str, list[dict]] = {}
    protocols: dict[str, Optional[str]] = {}
    extras: dict[str, list[tuple[str, dict]]] = {}
    sources = {s.name: s.source for s in servers}
    lock_path = Path(opts.lock)
    lock = {}
    if mode in ("inspect", "probe") and not opts.no_lock and lock_path.is_file():
        try:
            lock = json.loads(lock_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            notes.append(f"ignored unreadable lockfile {lock_path}")
    lock_changed = False
    web = CanaryWebServer() if mode == "probe" else None
    if mode in ("inspect", "probe"):
        for s in servers:
            if not s.is_local:
                notes.append(f"{s.name}: remote server, live checks for remote servers are not built yet")
                continue
            sandbox = mode == "probe"
            env, canaries, tmp = server_env(s, sandbox)
            file_canary = plant_file_canary(tmp) if tmp else None
            log(f"starting {s.name}: {s.command_line()}")
            client = None
            try:
                client = StdioClient(s.command, s.args, env)
                client.initialize(opts.timeout)
                protocols[s.name] = client.protocol_version
                tools = client.list_tools(opts.timeout)
                inventory[s.name] = tools
                log(f"  protocol {client.protocol_version}, {len(tools)} tools")
                for t in tools:
                    findings += check_tool(s.name, t, s.source)
                extra_items = client.list_extras(opts.timeout)
                extras[s.name] = extra_items
                if extra_items:
                    log(f"  {len(extra_items)} prompts, resources or instructions")
                for label, item in extra_items:
                    findings += check_tool(s.name, item, s.source, label=label)
                if not opts.no_lock and mode == "inspect":
                    f, ch = check_drift(lock, s, tools, opts.update_lock, extra_items,
                                        client.extras_complete, client.protocol_version, notes)
                    findings += f
                    lock_changed |= ch
                if mode == "probe":
                    findings += probe_tools(client, s, tools, canaries, min(opts.timeout, 15),
                                            opts.include_destructive, log, file_canary, web,
                                            getattr(opts, "shell", "auto"), notes)
            except (McpError, OSError) as e:
                notes.append(f"{s.name}: could not inspect ({_clip(str(e), 300)})")
            finally:
                if client:
                    client.close()
                if tmp:
                    shutil.rmtree(tmp, ignore_errors=True)
        findings += cross_server_checks(inventory, sources, extras)
    if web:
        web.close()
    if lock_changed and not opts.no_lock and mode == "inspect":
        lock["version"] = 1
        lock["tool"] = f"mcpproof {VERSION}"
        lock_path.write_text(json.dumps(lock, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
        notes.append(f"pinned tool definitions in {lock_path}")
    findings.sort(key=lambda f: (-SEV_RANK[f.severity], f.server, f.tool or "", f.rule))
    return {"version": VERSION, "mode": mode, "configs": [str(p) for p in paths],
            "servers": [s.name for s in servers],
            "tools_seen": sum(len(v) for v in inventory.values()),
            "protocols": protocols,
            "findings": [f.to_dict() for f in findings], "notes": notes}


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #

COLORS = {"critical": "\033[1;37;41m", "high": "\033[1;31m", "medium": "\033[33m", "low": "\033[36m"}


def render_text(report: dict, color: bool) -> str:
    def c(sev, s):
        return f"{COLORS[sev]}{s}\033[0m" if color else s

    lines = [f"mcpproof {report['version']} · {report['mode']} · {len(report['servers'])} servers"
             + (f", {report['tools_seen']} tools" if report["mode"] != "config" else "")
             + f" · {', '.join(report['configs']) or 'no config found'}", ""]
    if not report["findings"]:
        lines.append("No proven problems found.")
    for f in report["findings"]:
        where = f["server"] + (f" › {f['tool']}" if f.get("tool") else "")
        tag = "  [pattern match: read the evidence]" if f.get("confidence") == "pattern" else ""
        lines.append(f"{c(f['severity'], f['severity'].upper().ljust(8))}  {where}{tag}")
        lines.append(f"          {f['title']}")
        ev = f["evidence"].replace("\n", "\n                    ")
        lines.append(f"          Evidence: {ev}")
        lines.append(f"          Why:      {f['proof']}")
        lines.append("")
    counts = {s: sum(1 for f in report["findings"] if f["severity"] == s) for s in reversed(SEVERITIES)}
    patterns = sum(1 for f in report["findings"] if f.get("confidence") == "pattern")
    lines.append("Summary: " + ", ".join(f"{n} {s}" for s, n in counts.items())
                 + (f" ({len(report['findings']) - patterns} proven, {patterns} pattern matches)" if patterns else ""))
    for n in report["notes"]:
        lines.append(f"Note: {n}")
    return "\n".join(lines)


def render_sarif(report: dict) -> str:
    rules, results = {}, []
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    for f in report["findings"]:
        rules.setdefault(f["rule"], {"id": f["rule"], "shortDescription": {"text": f["title"]},
                                     "properties": {"security-severity": {"critical": "9.5", "high": "8.0",
                                                                          "medium": "5.5", "low": "3.0"}[f["severity"]]}})
        line = 1
        src = f.get("source")
        if src and os.path.isfile(src):
            try:
                text = Path(src).read_text(encoding="utf-8-sig")
                idx = text.find(f'"{f["server"].split(" [")[0].split(", ")[0]}"')
                if idx >= 0:
                    line = text.count("\n", 0, idx) + 1
            except OSError:
                pass
        uri = os.path.relpath(src) if src else "mcp.json"
        results.append({
            "ruleId": f["rule"], "level": level[f["severity"]],
            "properties": {"confidence": f.get("confidence", "proven"), "severity": f["severity"]},
            "message": {"text": f"[{f['server']}{' › ' + f['tool'] if f.get('tool') else ''}] {f['title']}. "
                                f"Evidence: {f['evidence']} Why: {f['proof']}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri.replace(os.sep, "/")},
                                                "region": {"startLine": line}}}],
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "mcpproof", "version": report["version"],
                                      "informationUri": HOMEPAGE, "rules": list(rules.values())}},
                  "results": results}]}, indent=2)


def _scan_until_stopped(paths: list[Path], opts) -> dict:
    """Run scan, turning SIGTERM (a CI timeout, `kill`) into a normal exit so every server that
    was started gets stopped on the way out instead of being left running."""
    if os.name != "posix" or threading.current_thread() is not threading.main_thread():
        return scan(paths, opts.mode, opts)

    def stop(signum, _frame):
        raise SystemExit(128 + signum)

    previous = signal.signal(signal.SIGTERM, stop)
    try:
        return scan(paths, opts.mode, opts)
    finally:
        signal.signal(signal.SIGTERM, previous)


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="mcpproof", description="MCP security scanner that only reports what it can prove.")
    ap.add_argument("mode", choices=["config", "inspect", "probe"], help="how deep to scan")
    ap.add_argument("configs", nargs="*", help="MCP config files (default: the usual locations)")
    ap.add_argument("--server", action="append", help="only scan this server (repeatable)")
    ap.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    ap.add_argument("--fail-on", choices=SEVERITIES, default="high", help="exit 1 at or above this severity")
    ap.add_argument("--timeout", type=float, default=60, help="seconds to wait for a server (default 60)")
    ap.add_argument("--lock", default="mcpproof.lock.json", help="where pinned tool hashes live")
    ap.add_argument("--no-lock", action="store_true", help="do not read or write the lockfile")
    ap.add_argument("--update-lock", action="store_true", help="accept changed tool definitions")
    ap.add_argument("--yes", action="store_true", help="probe: confirm you are in a throwaway environment")
    ap.add_argument("--include-destructive", action="store_true", help="probe: also call tools marked destructive")
    ap.add_argument("--shell", choices=["auto", "unix", "windows", "all"], default="auto",
                    help="probe: which shells to target with injection tests (default: unix, plus windows on Windows)")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--version", action="version", version=f"mcpproof {VERSION}")
    opts = ap.parse_args(argv)

    if opts.mode == "probe" and not opts.yes:
        print("probe calls every tool with test inputs. Tools can have side effects (files, messages,\n"
              "API calls). Real secrets are swapped for fake ones, but run this in a throwaway VM or\n"
              "container, then add --yes.", file=sys.stderr)
        return 2
    paths = [Path(p) for p in opts.configs] or find_default_configs()
    if not paths:
        print("No MCP config found. Pass a path, for example: mcpproof config ~/.cursor/mcp.json", file=sys.stderr)
        return 2
    report = _scan_until_stopped(paths, opts)
    if opts.format == "json":
        print(json.dumps(report, indent=2, ensure_ascii=False))
    elif opts.format == "sarif":
        print(render_sarif(report))
    else:
        print(render_text(report, color=sys.stdout.isatty() and not os.environ.get("NO_COLOR")))
    worst = max((SEV_RANK[f["severity"]] for f in report["findings"]), default=-1)
    return 1 if worst >= SEV_RANK[opts.fail_on] else 0


if __name__ == "__main__":
    sys.exit(main())
