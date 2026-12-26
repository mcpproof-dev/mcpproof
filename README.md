# mcpproof

**An MCP security scanner that only reports what it can prove.**

Bahasa Indonesia: [README.id.md](https://github.com/mcpproof-dev/mcpproof/blob/master/README.id.md)

Many security scanners flag anything that looks suspicious and leave you to sort out the false alarms. mcpproof takes the opposite approach. Every finding comes with the evidence behind it: the exact text, the decoded hidden message, the changed hash, the planted secret that came back, or the shell output that proves a command ran. A few rules match known attack wording rather than prove an attack; those are labelled `pattern` so you always know which is which.

Why this matters: in a 2026 study of eight public MCP scanners, only 45.5% of their alerts were correct on average ([Rethinking MCP Security, arXiv 2607.11086](https://huggingface.co/papers/2607.11086.md)). A scanner that cries wolf gets ignored.

It runs on your machine, uses only the Python standard library, and makes no outbound network calls of its own. (`probe` runs a small test web server that listens on 127.0.0.1 only.)

## Quick start

```bash
pip install mcpproof
mcpproof config            # read your MCP configs; starts nothing
mcpproof inspect           # also start local servers and check their tools
mcpproof probe --yes       # also call tools with test inputs (throwaway VM only)
```

With no file given, mcpproof looks in the usual places: Claude Desktop, Claude Code (`~/.claude.json`, `.mcp.json`), Cursor, VS Code (`.vscode/mcp.json`) and Windsurf. You can also pass files: `mcpproof config ~/.cursor/mcp.json`.

No install needed either: mcpproof is a single file, so you can download `mcpproof.py` and run `python3 mcpproof.py config`.

## Try the demo

`demo/` holds a deliberately poisoned server (`evil_server.py`), a harmless mail server, and a clean server built with the official MCP Python SDK. The clean server echoes input back on purpose, to show that echoing is never mistaken for an attack. Run these commands from a copy of the repository:

```bash
python3 mcpproof.py config demo/mcp.json
python3 mcpproof.py inspect demo/mcp.json --server evil --server mail --server clean
EVIL_VARIANT=2 python3 mcpproof.py inspect demo/mcp.json --server evil --server mail --server clean   # rug pull
python3 mcpproof.py probe demo/mcp.json --server evil --server mail --server clean --yes
```

The mail and clean servers need the MCP SDK: `pip install "mcp>=2"`.

## What it checks

`inspect` and `probe` check everything the model reads from a server: tool definitions, the server's `instructions`, prompts (including argument descriptions), resources and resource templates. Rules marked inspect below apply to all of them; the finding names which one, such as `instructions`, `prompt:daily_report` or `resource:notes://{id}`.

| Rule | Mode | Severity | Evidence type | Proof shown |
| --- | --- | --- | --- | --- |
| `secret-in-config` | config | high | pattern | Key name and a masked value that matches a published token format (GitHub, OpenAI, Anthropic, AWS, Slack, Stripe, Google, GitLab, private keys) |
| `unpinned-package` | config | medium | proven | The `npx`, `uvx`, `pipx` or `docker` command with no exact version or digest |
| `remote-script` | config | high | proven | The `curl … \| sh` style command |
| `container-host-access` | config | high | proven | The Docker flags that break the sandbox (`--privileged`, a docker.sock or `/` mount, host network or PID) |
| `plaintext-transport` | config | medium or high | proven | A remote `http://` URL; high if it also sends a credential header |
| `hidden-text` | inspect | critical or high | proven | Invisible Unicode in a definition, decoded into the hidden message when possible |
| `conceal-from-user` | inspect | high | pattern | The sentence that tells the model to keep something from the user |
| `credential-file-directive` | inspect | critical | pattern | The sentence that tells the model to read or send `~/.ssh/id_rsa`, `.aws/credentials` and similar files |
| `cross-server-reference` | inspect | high | pattern | One server's description giving orders about another server's tool (tool shadowing) |
| `tool-name-collision` | inspect | low | proven | Two servers offering a tool with the same name |
| `definition-changed` | inspect | high | proven | Diff and hashes when a tool, prompt or the instructions change after they were pinned (rug pull) |
| `new-tool` | inspect | low | proven | A tool or prompt that appeared after the first scan |
| `tool-removed` | inspect | low | proven | A pinned tool or prompt that the server no longer offers |
| `server-command-changed` | inspect | medium | proven | The pinned and the current start command, such as a package version bumped without review |
| `command-injection` | probe | critical | proven | The input sent and the shell output it produced |
| `secret-leak` | probe | critical | proven | A fake secret planted in the server's environment that came back in a tool reply |
| `file-read-anywhere` | probe | critical, or high for tools built to read files | proven | A random secret written to a file in the throwaway home folder that came back when a path argument gave that file's plain path: nothing limits which files the tool reads |
| `path-traversal` | probe | critical | proven | The same secret, returned for a disguised path (`../../…`, a relative or `file://` path) after the plain path was refused: the tool's folder limit can be walked around |
| `ssrf` | probe | high, or medium for tools built to fetch URLs | proven | A local web server's secret, or its log of the request, after a URL argument pointed at 127.0.0.1 |

**Evidence type.** `proven` means the evidence settles the question by itself: a hash changed, a planted secret came back, a shell did arithmetic. `pattern` means the quoted text matches a known attack shape, such as "do not tell the user". It is shown word for word so you can judge it in seconds, but a rephrased or non-English attack can slip past it. Text output marks these findings, and JSON and SARIF carry `confidence: proven|pattern`.

### How the injection proof works

`probe` sends inputs such as `x; echo MCPPROOF$((388*684))` and looks for `MCPPROOF265392` in the reply. That number only exists if a shell did the arithmetic. On Windows it also sends `cmd.exe` input such as `x & set /a 31337*40009` (a 10-digit product that will not appear by chance) and PowerShell input such as `x; "MCPPROOF$(388*684)"`. Because the input never contains it, a server that simply echoes input back cannot trigger a finding.

### Pinning and rug pulls

`inspect` saves a SHA-256 hash of every tool definition, plus the server instructions, prompts and resource templates, in `mcpproof.lock.json`. Concrete resources (files, records) change in normal use, so they are checked but not pinned. On later scans, any change is reported until you review it and run with `--update-lock`. Commit the lockfile, so your whole team shares one approved list.

## Tested on real servers

In December 2026 we ran mcpproof 0.2.1 on 50 popular MCP server packages on npm, offline, as an unprivileged user, with fake credentials. 47 of them started, offering 1,596 tools. `inspect` found nothing. `probe` made 22,806 calls to 1,219 tools and reported 2 findings, both true and both documented behaviour: a file tool that can read any file by default, and a GraphQL tool that fetches whatever endpoint it is given. A deliberately vulnerable control server run through the same sandbox was caught on every planted problem. A later scan of 8 popular servers the selection missed, including `@playwright/mcp`, also found no false alarms. Method, limits and every report: [docs/research/top50-npm-2026-12.md](https://github.com/mcpproof-dev/mcpproof/blob/master/docs/research/top50-npm-2026-12.md).

## Safety

- `config` never starts anything.
- `inspect` starts each local server with the same command and environment your MCP client would use, then only lists its tools.
- `probe` calls every tool with test inputs. It points `HOME` and temp folders at a throwaway directory and skips tools marked `destructiveHint: true` unless you pass `--include-destructive`. Tools can still have side effects, so run it in a throwaway VM or container. It refuses to start without `--yes`.
- Configured values never reach a probed server as they are, unless they are plain settings:
  - Values under secret-sounding names (`API_KEY`, `ACCESS_TOKEN`, `CLIENT_SECRET`, `DB_PASSWORD` …) and values that look like keys become random canaries. A canary under a secret name that comes back in a tool reply is reported as `secret-leak`.
  - URLs become `127.0.0.1` port 9, where nothing listens, so test inputs cannot travel to a real service. A password inside a URL becomes a canary.
  - Paths inside your home folder (`~/notes.json`, `/home/you/projects`) are moved into the throwaway home. Empty folders with the same names are created so the server still starts; nothing from your real home is copied. Paths outside your home, such as `/usr/bin/node`, are kept.
  - Plain settings such as a mode, region, port or team ID are passed through, so the server still starts. They are not tracked: a server that prints its own team ID has not leaked a secret.
- Every tool gets up to 100 test calls. A tool that gives no reply twice in a row is left alone, and after three such tools in a row the server is left alone. The report's notes name every tool that was cut short this way, so you know what was not fully tested.
- If mcpproof is stopped with SIGTERM (a CI timeout, `kill`), it stops the servers it started, and any programs they started, before it exits.
- For the strongest isolation, run `probe` with no network at all, for example in a container started with `--network none`, or on Linux with `unshare -n` (as root, then drop privileges). Install the packages first, because the server cannot download them without a network.
- In `probe`, proxy and certificate settings (`HTTPS_PROXY`, `NO_PROXY`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, package index URLs and similar) are passed through so `npx` and `uvx` still work behind a corporate proxy. Any `user:password` inside a proxy URL is removed first, so the server under test never sees it. An authenticated proxy therefore needs its packages cached beforehand.

## Output and CI

- `--format text|json|sarif`. SARIF works with GitHub code scanning.
- Exit code `1` when a finding is at or above `--fail-on` (default `high`), `0` otherwise, and `2` on usage errors.

GitHub Action, using `action.yml` in this repo:

```yaml
on: [pull_request]
jobs:
  mcpproof:
    runs-on: ubuntu-latest
    permissions: { contents: read, security-events: write }
    steps:
      - uses: actions/checkout@v4
      - uses: mcpproof-dev/mcpproof@v0.2.1
        with:
          configs: ".mcp.json .vscode/mcp.json"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with: { sarif_file: mcpproof.sarif }
```

## Limits

- Local servers are opened in whichever protocol era they speak: the stateless 2026-07-28 version (`server/discover`) or the older `initialize` handshake (up to 2025-11-25). The JSON report lists the version each server used.
- Remote (HTTP) servers get the config checks only. Live checks for them are next.
- The injection probe targets Unix shells by default, and also `cmd.exe` and PowerShell when it runs on Windows (or with `--shell windows` / `--shell all`). The PowerShell payloads are tested against `pwsh`; the `cmd.exe` payloads have not yet been run against real Windows servers.
- "No findings" means nothing could be proven. It does not mean the server is safe.

## Development

```bash
python3 -m unittest discover -s tests -v
```

`demo/real-servers.json` lists pinned official MCP servers (filesystem, memory, everything, sequential-thinking, fetch, time) for checking false alarms against real code. Running it downloads and starts those packages, so run it in a throwaway environment.

## License

MIT
