# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0
#
# Static BotVow Go CLI. Multi-stage: golang builder -> scratch.
#   docker build --build-arg VERSION=0.6.1 -t botvow:0.6.1 .
#   docker run --rm botvow:0.6.1 --version
#   docker run --rm -v "$PWD:/work" -w /work botvow:0.6.1 verify receipt.json
#
# The local MCP server image is Dockerfile.mcp.

FROM golang:1.23-alpine@sha256:383395b794dffa5b53012a212365d40c8e37109a626ca30d6151c8348d380b5f AS builder
WORKDIR /src
COPY go/botvow/go.mod ./
COPY go/botvow/ ./
ARG VERSION=0.6.1
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/botvow ./cmd/botvow

FROM scratch
ARG VERSION=0.6.1
LABEL org.opencontainers.image.title="botvow" \
      org.opencontainers.image.description="Static BotVow CLI: sign, verify, inspect and audit co-signed receipt chains." \
      org.opencontainers.image.source="https://github.com/Santiago1971/botvow" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=builder /out/botvow /botvow
ENTRYPOINT ["/botvow"]
