# Framework adapters

Independent, copy-paste adapters that record a tool call or a task delegation as a co-signed botvow/0.3 receipt. They reuse [`tools/mcp_middleware.py`](../../tools/mcp_middleware.py). The receipt stores the tool or delegation name, the SHA-256 of the canonical arguments, and the SHA-256 of the canonical response. Raw arguments are not stored.

These are independent examples. No affiliation, partnership, endorsement, or certification by LangChain, OpenAI, CrewAI, or any other third party is implied. The repository tests do not install `langchain`, `langgraph`, `openai-agents`, or `crewai`.

botvow/0.3 needs hybrid keys (`botvow keygen --pq`). Private keys stay on the local machine. Never commit a `.key.json` file.

```bash
python3 examples/framework-adapters/run.py
```

## LangChain / LangGraph

```python
from mcp_middleware import BotVowMCP
from langchain_adapter import wrap_tool, wrap_tools
vow = BotVowMCP(["caller.key.json", "server.key.json"], out_path="receipt.json")
search = wrap_tool(vow, search_catalog)          # LangChain tool or callable
result = search.invoke({"q": "mug"})
# LangGraph: ToolNode(wrap_tools(vow, [search_catalog]))
```

## OpenAI Agents SDK

```python
from mcp_middleware import BotVowMCP
from openai_agents_adapter import wrap_function_tool
vow = BotVowMCP(["caller.key.json", "server.key.json"], out_path="receipt.json")
search = wrap_function_tool(vow, search_catalog)  # function or FunctionTool
result = search(q="mug")
```

## CrewAI

```python
from mcp_middleware import BotVowMCP
from crewai_adapter import wrap_tool, wrap_task
vow = BotVowMCP(["caller.key.json", "server.key.json"], out_path="receipt.json")
search = wrap_tool(vow, SearchCatalogTool())
result = search.run(q="mug")
# task delegation: wrap_task(vow, "lookup", handler)({"q": "mug"})
```

Verify offline: `botvow verify receipt.json`. MCP-only wiring (no tool wrap) stays in [`examples/frameworks/`](../frameworks/).
