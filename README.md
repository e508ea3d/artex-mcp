# artex-mcp

An [MCP](https://modelcontextprotocol.io) server for [ARTEX](https://github.com/BaaRai/ARTEX),
the self-hosted autonomous pentest platform. It lets your AI assistant (Claude Code, Claude
Desktop, Cursor, VS Code, Codex, or any other MCP client) read ARTEX findings, HTTP evidence and
reports directly, so you can stop exporting files and pasting them into chat.

Ask your assistant things like:

- *"Give me an overview of open findings, worst first."*
- *"Summarise everything ARTEX found in task 12 and draft the executive summary."*
- *"Show me the request and response that prove finding #57, and suggest a fix in this codebase."*
- *"Which high-severity findings are still unverified?"*

> **Setting this up with an AI agent?** Point it at [AGENTS.md](AGENTS.md). That file is a
> step-by-step setup procedure written for agents.

## How it works

```
AI assistant ──stdio (MCP)──▶ artex-mcp ──HTTPS/HTTP REST──▶ ARTEX (:8787)
```

`artex-mcp` is a single static binary with no dependencies. Your MCP client launches it as a
local subprocess. It logs in to ARTEX with the admin password and reads data through ARTEX's own
REST API. It needs no database access and no ARTEX plugin or patch, and it works with a local
or a remote ARTEX.

Built and tested against ARTEX **0.7.x**.

## Install

Choose one. You don't need Go for the first two.

**One-line installer (recommended).** This downloads the right prebuilt binary for your OS and
CPU, checks it against the release checksums, and installs it.

```bash
# macOS / Linux → ~/.local/bin/artex-mcp
curl -fsSL https://raw.githubusercontent.com/e508ea3d/artex-mcp/main/install.sh | sh
```

```powershell
# Windows (PowerShell) → %LOCALAPPDATA%\Programs\artex-mcp\artex-mcp.exe
irm https://raw.githubusercontent.com/e508ea3d/artex-mcp/main/install.ps1 | iex
```

Set `ARTEX_MCP_VERSION=v0.1.0` to pin a version, or `ARTEX_MCP_INSTALL_DIR` to change where the
binary goes. The installer prints the absolute path you'll need for the client config. To see
what you're running first, read [install.sh](install.sh) or [install.ps1](install.ps1).

**Manual download.** Download the archive for your OS and CPU from
[Releases](https://github.com/e508ea3d/artex-mcp/releases), extract it, and put `artex-mcp`
somewhere stable, for example `~/.local/bin/`. On macOS, if the binary is blocked, clear the
download quarantine with `xattr -d com.apple.quarantine ~/.local/bin/artex-mcp`.

**With Go 1.22+:**

```bash
go install github.com/e508ea3d/artex-mcp@latest
# the binary lands in "$(go env GOPATH)/bin/artex-mcp"
```

**From source:**

```bash
git clone https://github.com/e508ea3d/artex-mcp && cd artex-mcp
make build            # -> ./bin/artex-mcp
```

## Verify the connection

```bash
ARTEX_URL=http://localhost:8787 ARTEX_PASSWORD='your-admin-password' artex-mcp check
```

```
artex-mcp v0.1.0, ARTEX_URL=http://localhost:8787
ok    ARTEX is reachable
ok    using ARTEX_PASSWORD
ok    authenticated and findings are readable
ok    3 task(s) visible
READY artex-mcp can serve this ARTEX instance
```

Each failure line says what to fix. Run `check` before you register the server with a client.

## Connect your AI client

Every client needs the same three things: the **absolute path** to the binary, `ARTEX_URL`, and
`ARTEX_PASSWORD`. Use an absolute path, because GUI apps don't load your shell's `PATH`. Ready
configs for each client are in [`examples/`](examples).

**Claude Code**

```bash
claude mcp add artex --scope user \
  -e ARTEX_URL=http://localhost:8787 \
  -e ARTEX_PASSWORD='your-admin-password' \
  -- /absolute/path/to/artex-mcp
```

Then run `claude mcp list`. It should show `artex: … ✓ Connected`.

**Claude Desktop.** Merge [`examples/claude_desktop_config.json`](examples/claude_desktop_config.json)
into `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS) or
`%APPDATA%\Claude\claude_desktop_config.json` (Windows), then restart the app.

**Cursor.** [`examples/cursor-mcp.json`](examples/cursor-mcp.json) goes into `~/.cursor/mcp.json`.

**VS Code (Copilot agent mode).** [`examples/vscode-mcp.json`](examples/vscode-mcp.json) goes into
`.vscode/mcp.json`. VS Code prompts for the password, so it isn't stored in the file.

**Codex CLI.** Add [`examples/codex-config.toml`](examples/codex-config.toml) to `~/.codex/config.toml`.

**Any other MCP client.** Use the stdio transport: command `/absolute/path/to/artex-mcp`, no
arguments, and the environment variables below.

## Configuration

| Variable | Required | Meaning |
| --- | --- | --- |
| `ARTEX_URL` | no | ARTEX base URL. Default `http://localhost:8787`. |
| `ARTEX_PASSWORD` | yes\* | ARTEX admin password (username is always `ARTEX`). The server logs in itself and logs in again when the session expires. |
| `ARTEX_TOKEN` | yes\* | Alternative to the password: a session JWT (the `artex_token` cookie). Expires after 7 days. |
| `ARTEX_MCP_ALLOW_WRITE` | no | `1` enables the `update_finding` tool. Without it the server is read-only. |

\* One of `ARTEX_PASSWORD` or `ARTEX_TOKEN`.

## Tools

| Tool | Returns |
| --- | --- |
| `list_tasks` | Tasks with status, goal progress and finding counts by severity. |
| `finding_stats` | Counts over all findings by severity, status and vulnerability class. |
| `list_findings` | A compact, paged list. Filters: severity, status, report state, verification, class, task, company, free text. Sorted newest first or by severity. |
| `get_finding` | One finding in full: summary, evidence, report, verification, proof-of-exploit level, assets, and bound HTTP exchanges. |
| `get_finding_traffic` | The captured request and response behind a finding, paged 8 KB at a time. |
| `get_finding_lineage` | The exploration path (goal → intents → facts → finding) that led to the finding. |
| `get_task_report` | ARTEX's Markdown report for a task. |
| `export_findings` | Filtered, selected or all findings as one Markdown, CSV or JSON document. |
| `update_finding` | *Write; only with `ARTEX_MCP_ALLOW_WRITE=1`.* Sets status, severity or report state. |

One tool result is capped at about 200 KB. Larger output is cut off, and the result says so.

## Security

- **Credentials.** The server acts with the full ARTEX admin session. Keep the password in your
  client's user-level config, which is not committed anywhere, or use VS Code's password prompt.
  Never put it in a repo-level config that gets pushed.
- **Untrusted content.** Findings and HTTP bodies contain text captured from the target you
  tested, and a hostile target can plant prompt-injection text in them. The server tells the
  assistant to treat this content as data. Still, review what the assistant proposes before it
  runs commands or edits code based on findings.
- **Data leaves your machine.** Everything the assistant reads goes to its LLM provider. Think
  about that before you point it at a client's engagement data.
- **Remote ARTEX.** Use `https://`, or an SSH tunnel (`ssh -L 8787:127.0.0.1:8787 host`). The
  session token travels in every request.

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `check`: *ARTEX is not reachable* | Start ARTEX (`docker compose ps`) and fix `ARTEX_URL`'s scheme, host and port. |
| `check`: *rejected the credentials* | Wrong password, or ARTEX setup isn't finished. Log in to the web UI once to confirm it. |
| `check`: *too many login attempts* | ARTEX rate-limits logins per IP. Wait for the stated time. |
| Client shows the server as failed or shows no tools | Use the absolute binary path, run `check` with the same env, and restart the client after editing its config. |
| Tools error with `401` after a few days | You used `ARTEX_TOKEN` and it expired. Switch to `ARTEX_PASSWORD`. |

## Development

```bash
make test     # go vet + race-enabled tests against a fake ARTEX API
make build    # ./bin/artex-mcp
```

Releases: push a `vX.Y.Z` tag and GitHub Actions builds archives for Linux, macOS and Windows
(amd64/arm64).

## License

MIT. See [LICENSE](LICENSE). ARTEX itself is a separate project under AGPL-3.0. This server
contains no ARTEX code; it only talks to ARTEX's HTTP API.
