#!/usr/bin/env sh
# Register artex-mcp with Claude Code for your user (all projects).
# Fill in the three values, run it, then start a new Claude Code session.
BIN="/absolute/path/to/artex-mcp"
ARTEX_URL="http://localhost:8787"
ARTEX_PASSWORD="your-admin-password"

claude mcp add-json artex --scope user \
  "{\"type\":\"stdio\",\"command\":\"$BIN\",\"args\":[],\"env\":{\"ARTEX_URL\":\"$ARTEX_URL\",\"ARTEX_PASSWORD\":\"$ARTEX_PASSWORD\"}}"
claude mcp list
