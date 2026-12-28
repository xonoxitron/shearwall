# SHEARWALL MCP Client Configurations (`2025-06-18`)

Drop-in synchronous stdio JSON-RPC 2.0 MCP client configurations for **SHEARWALL** (`shearwall mcp`).
The MCP server runs 100% offline with zero network sockets, zero external MCP dependencies, and strictly read-only defaults.

## Included Configurations

- **Claude Desktop / Claude Code:** [claude_desktop_config.json](claude_desktop_config.json)
- **Cursor IDE (`.cursor/mcp.json`):** [cursor_mcp.json](cursor_mcp.json)
- **Antigravity:** [antigravity_mcp.json](antigravity_mcp.json)
- **Codex CLI (`~/.codex/config.toml`):** [codex_cli_config.toml](codex_cli_config.toml)

## Quick Smoke Test

```bash
printf '%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke","version":"0.1.0"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
  | shearwall mcp --workspace-dir .
```

See [../../skills/shearwall/SKILL.md](../../skills/shearwall/SKILL.md) for the complete AI-agent autonomous hardening workflow.
