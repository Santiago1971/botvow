# Official MCP SDK receipts

Copy about five lines into an official MCP SDK server. Each tool call writes a co-signed botvow/0.3 receipt with the tool name and the SHA-256 of the canonical arguments and response. Raw arguments are not stored. botvow/0.3 needs hybrid keys (`botvow keygen --pq`).

The examples run without the optional `mcp` / `@modelcontextprotocol/sdk` packages: tests use a duck-typed stub with the same `.tool()` / `registerTool` shape. Install the official SDK only when you wire a real server.

Fictional keys are generated in a temporary directory and deleted on exit. Never commit a `.key.json` file.

## Python (`mcp` / FastMCP)

```python
from mcp.server.fastmcp import FastMCP
from mcp_middleware import BotVowMCP
from python_adapter import record_tools
mcp, vow = FastMCP("catalog"), BotVowMCP(["server.key.json"], peer_paths=["caller.pub.json"], out_path="receipt.json")
record_tools(mcp, vow)
```

From a clone, with `cryptography>=48`:

```bash
python3 examples/mcp-server-receipts/run_python.py
# VERIFY OK
```

`record_tools` wraps every `@mcp.tool()` handler. The official package is optional: `pip install mcp` only if you run a real FastMCP process.

## Node (`@modelcontextprotocol/sdk`)

```js
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { BotVowMCP } from "./js/mcp-middleware.mjs";
import { recordTools } from "./examples/mcp-server-receipts/node_adapter.mjs";
const server = new McpServer({ name: "catalog", version: "0.4.2" });
recordTools(server, new BotVowMCP({ keyPaths: ["server.key.json"], peerPaths: ["caller.pub.json"], outPath: "receipt.json" }));
```

From a clone (Node 20+, no `npm install`):

```bash
node examples/mcp-server-receipts/run_node.mjs
# VERIFY OK
```

`recordTools` wraps `server.registerTool` and `server.tool` callbacks. The official SDK is optional.

## Verify the receipt

```bash
python3 tools/botvow.py verify receipt.json
node --input-type=module -e 'import { readFileSync } from "node:fs"; import { verifyReceipt } from "./js/botvow.mjs"; const r = verifyReceipt(JSON.parse(readFileSync("receipt.json","utf8"))); if (!r.ok) process.exit(1); console.log("NODE VERIFY OK");'
```
