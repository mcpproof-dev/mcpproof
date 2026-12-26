# Changelog

## 0.2.1 (2026-12-26)

First public release.

### Fixed
- A rare lost reply when one scan opens several servers in a row. Closing a server's pipes while its reader thread was still reading let that thread read from the next server's pipe when the operating system reused the file descriptor number, which could swallow the first bytes of the next server's reply. The client now stops its reader threads before closing the pipes. This was the intermittent failure in `test_slow_modern_server_recovers_through_32022`; under heavy CPU load the old code lost a reply in 5 of 150 handshakes and the new code in 0 of 150.
- `probe` no longer breaks servers that need a URL, a path or a plain setting in their environment. Before, every configured value was replaced by a random canary, so a server that checks that its API address is a URL refused to start.
- `probe` now tests every tool. Its budget of 400 calls was shared by the whole server, so on a server with dozens of tools the later tools could go untested, and the report did not say so. The budget is now 100 calls per tool.
- A tool that hangs no longer stalls the whole probe. After 2 calls in a row get no reply, the tool is left alone; after 3 such tools in a row, the server is left alone. Both are reported in the notes.
- Servers are no longer left running when mcpproof is stopped with SIGTERM (for example by a CI timeout), and programs a server started (an `npx` child, a browser) are stopped with it when the scan ends.
- GitHub Action: when no MCP config file is found, it now writes an empty SARIF report, so an `upload-sarif` step after it (as in the README example) no longer fails.

### Changed
- The project now lives at https://github.com/mcpproof-dev/mcpproof (homepage, SARIF `informationUri` and the GitHub Action example).
- How `probe` stands in for configured values. Values under secret-sounding names, and values that look like keys, still become canaries. URLs now become `127.0.0.1` port 9, so test inputs cannot reach a real service, and a password inside a URL becomes a canary. Paths inside your home folder are moved into the throwaway home (as empty folders; nothing is copied). Plain settings (mode, region, port, team ID) and paths outside your home are passed through. Only canaries under secret names are tracked, so a server that prints its own team ID is no longer at risk of a false `secret-leak`.
- `ssrf`: a tool also counts as built to fetch URLs when the argument we used is documented as a URL to request (for example "Target GraphQL HTTP/HTTPS URL"), so it gets medium with by-design advice instead of high.
- The file-reading probe now tells two cases apart. `file-read-anywhere` (new): the tool returned the planted secret for the file's plain path, so nothing limits which files it reads; high for tools built for file access, critical otherwise. `path-traversal`: the tool refused the plain path but returned the secret for a disguised one, so its folder limit can be walked around; always critical.

## 0.2.0 (2026-12-13)

### Added
- Support for MCP protocol 2026-07-28: servers are opened with `server/discover` and the per-request `_meta` envelope, falling back to the `initialize` handshake (up to 2025-11-25) for older servers. The JSON report lists the protocol each server used.
- `inspect` and `probe` now check server `instructions`, prompts (including argument descriptions), resources and resource templates, not only tools. Instructions, prompts and resource templates are also pinned in the lockfile.
- `tool-removed` (low): a pinned tool or prompt that the server no longer offers.
- `server-command-changed` (medium): the server's start command differs from the pinned one, for example a bumped package version.
- `path-traversal` (critical, probe): proven by a random secret planted in a file in the throwaway home folder.
- `ssrf` (probe): proven by a canary web server on 127.0.0.1. High by default, medium for tools built to fetch URLs, with advice to block private addresses.
- Injection payloads for `cmd.exe` and PowerShell, used on Windows or with `--shell windows|all`.
- Every finding carries `confidence`: `proven` or `pattern`, shown in text, JSON and SARIF output.
- A note when a server switches protocol version between scans, since that can change its tool list.

### Fixed
- `probe` keeps proxy and certificate settings (`HTTPS_PROXY`, `NO_PROXY`, `SSL_CERT_FILE` and similar) so `npx` and `uvx` work behind corporate proxies. Credentials in proxy URLs are removed first.

### Changed
- README: removed an unsourced claim about a 2026 study, and explained the `proven` / `pattern` split.
- SARIF `informationUri` and the GitHub Action example now point to https://github.com/mcpproof-dev/mcpproof.

## 0.1.0 (2026-12-13)
- First beta: `config`, `inspect` and `probe` modes, lockfile for rug-pull detection, text, JSON and SARIF output, GitHub Action.
