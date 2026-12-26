# Evidence: scan of 50 popular MCP servers on npm, December 2026

These are the unedited JSON reports that mcpproof wrote during the scan described in [../top50-npm-2026-12.md](../top50-npm-2026-12.md). Every number in that write-up can be checked against them.

| Folder | What it holds |
| --- | --- |
| `inspect/` | 50 reports from `mcpproof inspect`, one per package |
| `probe/` | 47 reports from `mcpproof probe`, one per package that started (3 did not start) |
| `control/` | The `probe` report for mcpproof's deliberately vulnerable demo server, run through the same sandbox to show the checks work there |
| `supplement-2026-12-22/` | The supplementary scan of 8 servers the selection missed: `inspect/`, `probe/` (including `_playwright_mcp-include-destructive.json`, the extra run that also called tools marked destructive, and `chrome-devtools-mcp-headless.json`, the rerun of the main run's `chrome-devtools-mcp` with Chrome in headless mode) and `control/`. All written by the released build of 0.2.1 |
| `SHA256SUMS` | Checksums of every report. Run `sha256sum -c SHA256SUMS` in this folder |

File names are npm package names with `@` and `/` replaced by `_`, for example `_wonderwhy-er_desktop-commander.json` for `@wonderwhy-er/desktop-commander`.

## Reading a report

- `tools_seen`: how many tools the server offered.
- `findings`: what mcpproof proved, each with `evidence` (the input sent and what came back) and `proof` (why that settles it). An empty list means nothing could be proven, not that the server is safe.
- `notes`: what could not be tested, for example a tool that stopped answering.
- `source`: the config file mcpproof read inside our sandbox. The paths are from that sandbox.

Canary values (`mcpproof-file-canary-…`, `MCPPROOF…`, `/mcpproof-…`) are random for each run, so a new run gives the same findings with different random strings.

## Which build wrote which report

All reports say version 0.2.1. Two builds of 0.2.1 were used:

- **The released build** wrote all `inspect` reports, the `control` report, and the `probe` reports for `@azure-devops/mcp`, `@letoribo/mcp-graphql-enhanced`, `@wonderwhy-er/desktop-commander` and `kubernetes-mcp-server`.
- **An earlier build** wrote the other 43 `probe` reports. It differed only in how the severity of an SSRF finding is chosen. None of those 43 reports has any finding, so the difference does not affect them.

## Repeating a finding yourself

See "Evidence and reproducing" in [../top50-npm-2026-12.md](../top50-npm-2026-12.md#evidence-and-reproducing) for Docker steps that reproduce both findings.
