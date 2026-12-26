# Security policy

## Reporting a vulnerability in mcpproof

Please report security problems in mcpproof itself privately, not in a public issue. Use GitHub's **Report a vulnerability** button on the **Security** tab of this repository.

Examples of what to report:

- `probe` doing something outside its throwaway environment, or passing a real configured secret to a server under test
- mcpproof sending data anywhere, despite its promise to run offline
- a way for a malicious MCP server to crash, hang or mislead mcpproof into hiding a finding

Please include the mcpproof version, your operating system and Python version, and the steps or config that reproduce it.

We aim to reply within 3 days and to agree on a disclosure date with you. Coordinated disclosure is preferred, and we will credit you unless you ask us not to.

## False alarms

A finding that is wrong is a bug in mcpproof, and we treat it as one. Please open a normal issue with the command you ran and the finding as printed (remove anything private first).

## Vulnerabilities in other MCP servers

If mcpproof finds a problem in someone else's MCP server, report it privately to that server's maintainers first and give them reasonable time to fix it before you publish anything.

## Supported versions

Only the latest release gets security fixes.
