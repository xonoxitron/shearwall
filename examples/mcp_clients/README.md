# SHEARWALL & 8-Pillar Suite MCP Client Configurations (`2025-11-25` / `2025-06-18`)

Drop-in synchronous stdio JSON-RPC 2.0 MCP client configurations for **SHEARWALL** (`shearwall mcp`) and the unified **8-Pillar `xonoxitron` Cybersecurity Suite**.
All servers negotiate MCP **`2025-11-25`** (with automatic **`2025-06-18`** fallback), run 100% offline with zero network sockets, and confine file operations strictly to the configured workspace root.

## Single-Pillar Configurations (`shearwall` Only: `17` Tools)

- **Claude Desktop / Claude Code:** [claude_desktop_config.json](claude_desktop_config.json)
- **Cursor IDE (`.cursor/mcp.json`):** [cursor_mcp.json](cursor_mcp.json)
- **Antigravity:** [antigravity_mcp.json](antigravity_mcp.json)
- **Codex CLI (`~/.codex/config.toml`):** [codex_cli_config.toml](codex_cli_config.toml)

## Unified Multi-Pillar Suite Profiles (Safely Under the `128`-Tool LLM API Cap)

All three drop-in profiles use `--profile core` on `boresight` (`10` tools) and `metamorph` (`12` tools) so combined tool counts stay well below the `128`-tool LLM API ceiling:

| Profile File | Included MCP Servers (Exact Live Tool Counts) | Total Tools | Headroom (`< 128`) | Best For |
| :--- | :--- | :---: | :---: | :--- |
| **[`mcp-dream-team.json`](mcp-dream-team.json)** | `shearwall` (`17`) + `ironforge` (`8`) + `caisson` (`7`) + `caplock` (`6`) + `bulkhead` (`7`) + `boresight --profile core` (`10`) + `metamorph --profile core` (`12`) | **`67`** | `61` free | Full 8-pillar sovereign defense & purple-team workflow (`81` tools if optionally adding standalone `bounty-report-studio` `+14`; `72` with optional `asmie` MCP `+5`) |
| **[`mcp-blue-team.json`](mcp-blue-team.json)** | `shearwall` (`17`) + `ironforge` (`8`) + `caisson` (`7`) + `caplock` (`6`) + `bulkhead` (`7`) + `boresight --profile core` (`10`) | **`55`** | `73` free | Pure-Rust Zero-LLM Defense TCB (`45` tools) + read-only offline KEV/EPSS threat intel (`10` tools) |
| **[`mcp-red-team.json`](mcp-red-team.json)** | `boresight --profile core` (`10`) + `metamorph --profile core` (`12`) + `shearwall` (`17`, incl. `simulate_attack_paths` / `attack_sim`) | **`39`** | `89` free | Authorized red-team, exploit-chain kill-graph simulation & defensive closure (`58` tools with `--profile full` on `boresight` `20` + `metamorph` `21` + `shearwall` `17`; `41` tools pure-offense `full` without `shearwall`; `+14` with optional standalone `bounty-report-studio`) |

> **Workspace Placeholder Note:** `${workspaceFolder}` works out of the box in Cursor, VS Code, and Antigravity. For Claude Desktop or clients that do not expand `${workspaceFolder}`, replace it with your absolute project path (e.g., `/path/to/workspace`).

## Quick Smoke Test (`2025-11-25` & `2025-06-18` Negotiation)

```bash
printf '%s\n%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"smoke","version":"0.2.0"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke-compat","version":"0.2.0"}}}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}' \
  | shearwall mcp --workspace-dir .
```

See [../../docs/DREAM_TEAM_PLAYBOOKS.md](../../docs/DREAM_TEAM_PLAYBOOKS.md) for full multi-pillar operational recipes and [../../skills/shearwall/SKILL.md](../../skills/shearwall/SKILL.md) for the autonomous hardening workflow.
