# MCP clients

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors. Licence: CC BY 4.0.

The BotVow MCP server is a local stdio helper. It exposes `create_vow`, `verify_vow` and `check_mandate`. It does not keep receipts: save the JSON the tool returns. Anyone can later verify that file with the public keys in it.

The published PyPI package `botvow` 0.6.1 includes this server. These commands start it:

<!-- doc-test -->
```bash
pip install botvow
```

<!-- doc-test mcp -->
```bash
uvx botvow mcp
botvow mcp
botvow-mcp
python3 -m botvow mcp
```

From a clone, the same server is `python3 tools/mcp_server.py`.

`uvx` needs [uv](https://docs.astral.sh/uv/). After `pip install botvow`, `botvow mcp` and `botvow-mcp` are on `PATH`. With no arguments, `botvow` also starts the MCP server.

Each snippet below is a complete config file. Restart the client after you save it. Keep private `.key.json` files on this machine; pass their paths to `create_vow`. Do not paste key file contents into the chat.

## Claude Desktop

File: `claude_desktop_config.json`

- macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`
- Windows: `%APPDATA%\Claude\claude_desktop_config.json`
- Linux: `~/.config/Claude/claude_desktop_config.json`

```json
{
  "mcpServers": {
    "botvow": {
      "command": "uvx",
      "args": ["botvow", "mcp"]
    }
  }
}
```

## Cursor

File: `.cursor/mcp.json` in the project, or `~/.cursor/mcp.json` for this user.

```json
{
  "mcpServers": {
    "botvow": {
      "command": "uvx",
      "args": ["botvow", "mcp"]
    }
  }
}
```

## VS Code

File: `.vscode/mcp.json` in the workspace.

```json
{
  "servers": {
    "botvow": {
      "type": "stdio",
      "command": "uvx",
      "args": ["botvow", "mcp"]
    }
  }
}
```

## Generic stdio

Any MCP client that starts a local stdio server can use this JSON:

```json
{
  "transport": "stdio",
  "command": "uvx",
  "args": ["botvow", "mcp"]
}
```

Installed package, same transport:

```json
{
  "transport": "stdio",
  "command": "botvow-mcp",
  "args": []
}
```

From a clone:

```json
{
  "transport": "stdio",
  "command": "python3",
  "args": ["tools/mcp_server.py"]
}
```

Policy: [POLICY.md](../POLICY.md). Tool arguments: [AGENTS.md](../AGENTS.md). Verify a saved receipt in CI with the BotVow Verify action: [docs/github-action.md](github-action.md). To record a signed receipt around a tool call or an A2A task, see [integrations/mcp-a2a-middleware.md](integrations/mcp-a2a-middleware.md).
