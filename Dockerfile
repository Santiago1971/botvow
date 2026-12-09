# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0
# Local BotVow MCP server (stdio). No secrets required to start.
# Glama and other directories build this image and call tools/list.
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY tools/ /app/tools/
COPY schema/ /app/schema/
COPY examples/ /app/examples/
ENV PYTHONUNBUFFERED=1
WORKDIR /app
CMD ["python3", "tools/mcp_server.py"]
