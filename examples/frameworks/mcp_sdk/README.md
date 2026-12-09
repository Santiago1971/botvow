# Official MCP Python SDK

A short client that starts the BotVow MCP server over stdio, lists `create_vow` and `verify_vow`, creates a fictional receipt and verifies it. It uses `mcp.client.stdio` (`StdioServerParameters` and `stdio_client`) and `ClientSession` from the official MCP Python SDK.

```bash
pip install mcp
./examples/frameworks/mcp_sdk/run.sh
```

Private keys are generated in a temporary directory and deleted on exit. Never commit a `.key.json` file. All names are fictional.

The published command is `uvx botvow mcp` (`botvow mcp` speaks MCP on stdio). This script uses the same helper as the other examples in this folder: by default `python3 tools/mcp_server.py` from this clone, so it does not download the package. Set `BOTVOW_MCP=uvx` to run `uvx botvow`, or `BOTVOW_MCP=botvow-mcp` for an installed console script.

Copy-paste configs for Claude Desktop, Cursor and VS Code are on the developer page: [docs/dev/index.html](../../../docs/dev/index.html).
