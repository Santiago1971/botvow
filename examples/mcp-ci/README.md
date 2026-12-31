# Agent with MCP, receipt verified in CI

A short runnable example: a local agent starts the BotVow MCP server, signs a sample tool call, saves the receipt, and CI verifies that file.

Fictional keys are generated in a temporary directory and deleted on exit. Never commit a `.key.json` file. The names are fictional.

MCP client commands: [`docs/mcp-clients.md`](../../docs/mcp-clients.md).

## What it shows

1. **Agent signs via MCP.** `agent.py` starts `botvow mcp` (or `uvx botvow mcp`), then calls `create_vow` for a sample `search_catalog` tool call.
2. **Receipt saved.** The co-signed chain is written to [`out/receipt.json`](out/receipt.json). The MCP process does not keep the proof.
3. **CI verifies it.** The root **BotVow Verify** action checks the saved receipt with the public keys in the file.

From the repository root, after `pip install botvow`:

```bash
python3 examples/mcp-ci/agent.py
```

`agent.py` uses the Python standard library and a newline-delimited JSON-RPC stdio client. It does not need the MCP Python SDK.

## CI

Pin the action to a full commit SHA. Inputs: `files` (and the other inputs listed in [`action.yml`](../../action.yml)).

```yaml
- uses: Santiago1971/botvow@<full-commit-sha>
  with:
    files: examples/mcp-ci/out/receipt.json
```

This repository runs the same path in [`.github/workflows/example-mcp-ci.yml`](../../.github/workflows/example-mcp-ci.yml): install BotVow from source, run `agent.py`, then `uses: ./` on the produced receipt.
