# Examples

Index of every folder under `examples/`. Names and keys in these examples are fictional. Never commit a `.key.json` file.

| Example | Language | What it shows | Run command |
|---|---|---|---|
| [a2a-mcp-mandate](a2a-mcp-mandate/) | Python | Co-signs a purchase mandate with MCP, puts the reference on an A2A task, then runs `check_mandate`. | `./examples/a2a-mcp-mandate/run.sh` |
| [a2a-receipt](a2a-receipt/) | Python | Co-signs a first-contact A2A task receipt and verifies it with `--head`. | `python3 examples/a2a-receipt/run.py` |
| [a2a-receipts](a2a-receipts/) | Python | Exchanges a signed receipt on a loopback A2A JSON-RPC `tasks/send` call and rejects a tampered copy. | `python3 examples/a2a-receipts/demo.py` |
| [action](action/) | JSON | Sample sealed and tampered receipts for the GitHub Verify action. | `python3 tools/botvow.py verify examples/action/valid.json` |
| [agent-purchase](agent-purchase/) | Shell | Records a fictional mug purchase within an authorised budget, then verifies the receipt. | `./examples/agent-purchase/run.sh` |
| [agent-purchase-ap2](agent-purchase-ap2/) | Shell | Co-signs a botvow/0.3 receipt that stores a mandate SHA-256 and the label `ap2.intent_mandate`. | `./examples/agent-purchase-ap2/run.sh` |
| [agent-purchase-mandate](agent-purchase-mandate/) | Shell | Checks an in-bounds purchase result, an over-limit result, and a cancelled mandate. | `./examples/agent-purchase-mandate/run.sh` |
| [ap2-purchase-mandate](ap2-purchase-mandate/) | Python | Accepts an in-bounds captured result and rejects a declined out-of-bounds attempt. | `python3 examples/ap2-purchase-mandate/run.py` |
| [framework-adapters](framework-adapters/) | Python | Wraps a LangChain, OpenAI Agents SDK, or CrewAI tool call and writes a botvow/0.3 receipt. | `python3 examples/framework-adapters/run.py` |
| [frameworks](frameworks/) | Python | Attaches the local MCP server (`create_vow`, `verify_vow`) to agent frameworks and the MCP Python SDK. | `./examples/frameworks/run.sh` |
| [go-http](go-http/) | Go | Wraps `net/http` with `SignMiddleware` and `ReceiptTransport`, prints `VERIFY OK`, then tampers and prints `REJECTED`. | `cd examples/go-http && go run .` |
| [mcp-ci](mcp-ci/) | Python | Starts the local MCP server, saves a receipt, and leaves a file that CI can verify. | `python3 examples/mcp-ci/agent.py` |
| [mcp-server-receipts](mcp-server-receipts/) | Python / Node | Wraps official MCP SDK tool handlers so each call writes a co-signed receipt. | `python3 examples/mcp-server-receipts/run_python.py` |
| [mcp-tool-receipt](mcp-tool-receipt/) | Python | Records one MCP tool call as a sealed botvow/0.3 receipt and verifies it offline. | `python3 examples/mcp-tool-receipt/run.py` |
| [node-verify](node-verify/) | TypeScript | Verifies a sample receipt with the Node TypeScript verifier (`OK` / `REJECTED`). | `node --experimental-strip-types examples/node-verify/verify.ts examples/action/valid.json` |
| [two-agent-purchase](two-agent-purchase/) | Python | Co-signs a bounded purchase, rejects a one-character tamper, then revokes the buyer key. | `python3 examples/two-agent-purchase/demo.py` |
| [two-agents](two-agents/) | Shell | Delivers a file between two bots that each keep their own private key. | `./examples/two-agents/run.sh` |
| [two-bots](two-bots/) | Shell | Casa and Loja co-sign a botvow/0.3 receipt with the `botvow` CLI, then show a payload mismatch and a tampered receipt. | `sh examples/two-bots/run.sh` |

Each folder README has the full steps and expected output. A receipt is technical evidence, with no guaranteed legal value.
