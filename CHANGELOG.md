# Changelog

## v0.1.0 - 2026-11-30

First release.

- stdio MCP server exposing ARTEX tasks, findings, HTTP evidence, finding lineage, task reports
  and exports to MCP clients (Claude Code, Claude Desktop, Cursor, VS Code, Codex).
- Tools: `list_tasks`, `finding_stats`, `list_findings`, `get_finding`, `get_finding_traffic`,
  `get_finding_lineage`, `get_task_report`, `export_findings`, and optional `update_finding`
  (enabled with `ARTEX_MCP_ALLOW_WRITE=1`).
- `artex-mcp check` verifies the ARTEX URL and credentials before you connect a client.
- Logs in with `ARTEX_PASSWORD` and logs in again automatically when the session expires.
- One-line installers for macOS/Linux (`install.sh`) and Windows (`install.ps1`) that verify
  release checksums.
- Tested against ARTEX 0.7.x.
