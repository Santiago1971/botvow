# MCP tool-call receipt

A fictional caller bot and a fictional MCP server co-sign a botvow/0.3 receipt of one tool call: the tool name, the SHA-256 of the arguments, and the outcome. The receipt is sealed and verified offline in Python and in Node (`js/botvow.mjs`). The script makes no network call and does not start an MCP server.

Fictional keys are generated in a temporary directory and deleted on exit. Never commit a `.key.json` file. botvow/0.3 is hybrid-only (`cryptography>=48`).

From the repository root:

```bash
python3 examples/mcp-tool-receipt/run.py
```

After a receipt exists, the same offline checks are:

```bash
python3 tools/botvow.py verify receipt.json
node --input-type=module -e '
import { readFileSync } from "node:fs";
import { verifyReceipt } from "./js/botvow.mjs";
const r = verifyReceipt(JSON.parse(readFileSync("receipt.json", "utf8")));
if (!r.ok) { console.error(r.errors.join("\n")); process.exit(1); }
console.log("NODE VERIFY OK");
'
```

The receipt stores hashes and a short summary. Raw tool arguments are not kept in the chain.
