# Framework examples

Short, runnable examples that attach the local BotVow MCP server (`create_vow` and `verify_vow`) to agent frameworks and to the official MCP Python SDK, using each project's documented MCP client (checked 9 December 2026).

The same steps can also be done with the BotVow Python library, which every script runs first. That path needs no API key and no framework package.

```bash
./examples/frameworks/run.sh
# or one framework:
python3 examples/frameworks/openai_agents/run.py
python3 examples/frameworks/crewai/run.py
python3 examples/frameworks/langchain/run.py
python3 examples/frameworks/autogen/run.py
python3 examples/frameworks/mcp_sdk/run.py
```

Each script:

1. Creates and verifies a fictional two-party receipt with the Python library (always).
2. If that framework is installed, starts the local MCP server over stdio, lists `create_vow` and `verify_vow`, and calls them without an LLM when the adapter allows it.
3. With `--agent`, also runs a minimal agent that uses those tools. That path needs an LLM API key (typically `OPENAI_API_KEY`). If the key is missing, the script exits with a clear message and does not start the agent.

Private keys stay in a temporary directory and are deleted on exit. Never commit a `.key.json` file. All names are fictional.

The published MCP command is `uvx botvow` (see [AGENTS.md](../../AGENTS.md)). These examples default to `python3 tools/mcp_server.py` from this clone so they run without a PyPI download. Set `BOTVOW_MCP=uvx` to use `uvx botvow`, or `BOTVOW_MCP=botvow-mcp` for an installed console script.

BotVow is not a payment protocol and does not use blockchain. For how it sits next to AP2, ACP, Visa TAP and Mastercard Agent Pay / Verifiable Intent, see [docs/where-it-fits.md](../../docs/where-it-fits.md). A purchase-style receipt (authorisation, order, delivery) is in [examples/agent-purchase](../agent-purchase/).

## Documented integrations

| Example | Integration used | Official docs |
|---|---|---|
| [openai_agents](openai_agents/run.py) | `MCPServerStdio` (stdio MCP server on the agent) | [Model context protocol (MCP)](https://openai.github.io/openai-agents-python/mcp/) |
| [crewai](crewai/run.py) | `MCPServerAdapter` with `StdioServerParameters`; `--agent` also shows the `mcps=` DSL with `MCPServerStdio` | [Stdio transport](https://docs.crewai.com/en/mcp/stdio), [MCP overview](https://docs.crewai.com/en/mcp/overview) |
| [langchain](langchain/run.py) | `MCPAdapter` with an `MCPConfig` stdio server, tools passed to `create_agent` | [Model Context Protocol](https://docs.langchain.com/oss/python/langchain/mcp), [Connections](https://docs.langchain.com/oss/python/langchain/mcp/connections) |
| [autogen](autogen/run.py) | `StdioServerParams` and `mcp_server_tools` from `autogen_ext.tools.mcp` | [autogen_ext.tools.mcp](https://microsoft.github.io/autogen/stable/reference/python/autogen_ext.tools.mcp.html) |
| [mcp_sdk](mcp_sdk/run.py) | `stdio_client` and `ClientSession` from the official MCP Python SDK (`mcp.client.stdio.StdioServerParameters`) | [Python SDK](https://github.com/modelcontextprotocol/python-sdk) |

Install only the framework you want to try (optional extras; not required for the repository test suite):

```bash
pip install openai-agents          # OpenAI Agents SDK
pip install 'crewai-tools[mcp]'    # CrewAI MCPServerAdapter
pip install "langchain[mcp]"       # LangChain MCPAdapter (beta in langchain.mcp, >=1.4.0)
pip install "autogen-ext[mcp]" autogen-agentchat
pip install mcp                   # official MCP Python SDK client
```

The local MCP server speaks the official MCP stdio transport (newline-delimited JSON-RPC, [specification 2025-06-18](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports#stdio)) and, for compatibility with this repository's tests, also accepts LSP-style Content-Length framing.

CrewAI's `MCPServerAdapter` and AutoGen's `autogen_ext.tools.mcp` currently import MCP Python SDK 1.x APIs. If you have MCP SDK 2.x installed and those imports fail, the scripts say so and still complete the library path. To exercise those two adapters, install `mcp>=1.19,<2` in the same environment. AutoGen's `mcp_server_tools` factory also cannot wrap `verify_vow` today, because its schema converter requires a JSON `type` on every property and `receipt` is intentionally untyped (path or JSON). The example still lists and calls the tools through `create_mcp_server_session`, and verifies with `receipt_path`.

Microsoft is also developing [Agent Framework](https://learn.microsoft.com/en-us/agent-framework/user-guide/model-context-protocol/using-mcp-tools?pivots=programming-language-python) as a successor path from AutoGen. This folder uses AutoGen's current MCP adapters, as documented above.
