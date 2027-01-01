#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Extract marked documentation commands and check documentation links.

Commands are taken only from fenced blocks preceded by an HTML comment
marker such as ``<!-- doc-test -->``. Unmarked blocks are ignored.

Internal relative links and anchors in README.md, CONTRIBUTING.md,
AGENTS.md, llms.txt, docs/**/*.md, docs/llms.txt and the site HTML under
docs/ must resolve. External http(s) links are a separate check.

Usage:
  python3 tools/check_docs.py commands
  python3 tools/check_docs.py extract
  python3 tools/check_docs.py links
  python3 tools/check_docs.py links --external
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SITE_ROOT = os.path.join(ROOT, "docs")
GITHUB_REPO = "https://github.com/Santiago1971/botvow"
SITE_ORIGIN = "https://botvow.org"

MARKER_RE = re.compile(
    r"<!--\s*doc-test(?:\s+(.*?))?\s*-->",
    re.IGNORECASE,
)
FENCE_RE = re.compile(r"^```([^\n`]*)\n(.*?)^```", re.MULTILINE | re.DOTALL)
HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$", re.MULTILINE)
HTML_ID_RE = re.compile(
    r"""\b(?:id|name)\s*=\s*['"]([^'"]+)['"]""",
    re.IGNORECASE,
)
MD_LINK_RE = re.compile(
    r"""!?\[(?:[^\]]*)\]\(\s*<?([^)\s>]+)>?(?:\s+(?:"[^"]*"|'[^']*'))?\s*\)"""
)
MD_REF_DEF_RE = re.compile(
    r"""^\s{0,3}\[([^\]]+)\]:\s*<?(\S+?)>?(?:\s+(?:"[^"]*"|'[^']*'|\([^)]*\)))?\s*$""",
    re.MULTILINE,
)
HTML_ATTR_RE = re.compile(
    r"""\b(?:href|src)\s*=\s*['"]([^'"]+)['"]""",
    re.IGNORECASE,
)
BARE_URL_RE = re.compile(r"""https?://[^\s<>\]\)'"]+""")
FENCE_SPLIT_RE = re.compile(r"^```.*?^```", re.MULTILINE | re.DOTALL)

COMMAND_SOURCES = (
    {
        "path": "README.md",
        "start": "## Quickstart (60 seconds)",
        "end": "## External verifier challenge",
    },
    {"path": "docs/challenge/README.md"},
    {"path": "docs/errors.md"},
    {"path": "docs/mcp-clients.md"},
    {"path": "docs/python-api.md"},
    {"path": "docs/integrations/mcp-a2a-middleware.md"},
    {"path": "CONTRIBUTING.md"},
    {"path": "interop/ucp-1311/README.md"},
)

MCP_START_RE = re.compile(
    r"^(?:uvx\s+botvow(?:\s+mcp)?|botvow(?:\s+mcp)?|botvow-mcp|"
    r"python3\s+-m\s+botvow(?:\s+mcp)?|python3\s+tools/mcp_server\.py)\s*$"
)
PIP_INSTALL_RE = re.compile(
    r"""^pip(?:3)?\s+install\s+(?:-U\s+)?['"]?botvow(?:\[pq\])?['"]?\s*$"""
)
UVX_BOTVOW_RE = re.compile(r"^uvx\s+botvow\b")
PIPX_INSTALL_RE = re.compile(r"^pipx\s+install\s+botvow\b")

EXTERNAL_ALLOWLIST_HOSTS = {
    "linkedin.com",
    "www.linkedin.com",
    "forbes.com",
    "www.forbes.com",
    "twitter.com",
    "www.twitter.com",
    "x.com",
    "www.x.com",
    "mastercard.com",
    "www.mastercard.com",
    "doxychain.com",
    "www.doxychain.com",
}

SKIP_SCHEMES = {"mailto", "javascript", "data", "tel"}


class CheckError(Exception):
    """A documentation command or link check failed."""


def read_text(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def relpath(path, root=ROOT):
    return os.path.relpath(path, root).replace(os.sep, "/")


def section_text(text, start, end):
    i = text.index(start)
    j = text.index(end, i + len(start)) if end else len(text)
    return text[i:j]


def parse_marker_flags(raw):
    flags = {"mode": "ok", "timeout": None}
    if not raw:
        return flags
    for token in raw.split():
        if token in {"ok", "reject", "mcp", "skip"}:
            flags["mode"] = token
        elif token.startswith("timeout="):
            flags["timeout"] = float(token.split("=", 1)[1])
        elif token.startswith("expect="):
            value = token.split("=", 1)[1]
            if value in {"0", "ok"}:
                flags["mode"] = "ok"
            elif value in {"reject", "nonzero", "1"}:
                flags["mode"] = "reject"
            else:
                raise CheckError(f"unknown doc-test expect={value}")
        else:
            raise CheckError(f"unknown doc-test flag: {token}")
    return flags


def extract_marked_blocks(text, source="<text>"):
    """Return marked fenced blocks from markdown text.

    A marker applies to the next fenced block. Unmarked fences are ignored.
    """
    blocks = []
    lines = text.splitlines(keepends=True)
    i = 0
    pending = None
    pending_line = None
    while i < len(lines):
        line = lines[i]
        marker = MARKER_RE.search(line)
        if marker and line.strip().startswith("<!--"):
            pending = parse_marker_flags(marker.group(1))
            pending_line = i + 1
            i += 1
            continue
        if pending is not None and line.strip() == "":
            i += 1
            continue
        if line.startswith("```"):
            fence = line[3:].strip()
            lang = fence.split()[0] if fence else ""
            i += 1
            body = []
            while i < len(lines) and not lines[i].startswith("```"):
                body.append(lines[i])
                i += 1
            if i >= len(lines):
                raise CheckError(f"{source}:{pending_line or '?'}: unclosed fence")
            i += 1
            if pending is not None:
                blocks.append(
                    {
                        "source": source,
                        "line": pending_line,
                        "lang": lang.lower(),
                        "mode": pending["mode"],
                        "timeout": pending["timeout"],
                        "body": "".join(body),
                    }
                )
                pending = None
                pending_line = None
            continue
        if pending is not None and line.strip():
            raise CheckError(
                f"{source}:{pending_line}: doc-test marker is not followed by a fenced block"
            )
        i += 1
    if pending is not None:
        raise CheckError(f"{source}:{pending_line}: doc-test marker has no fenced block")
    return blocks


def extract_repo_commands(root=ROOT):
    blocks = []
    for spec in COMMAND_SOURCES:
        path = os.path.join(root, spec["path"])
        text = read_text(path)
        if spec.get("start"):
            text = section_text(text, spec["start"], spec.get("end"))
        blocks.extend(extract_marked_blocks(text, spec["path"]))
    return blocks


def command_lines(body):
    lines = []
    for raw in body.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        lines.append(stripped)
    return lines


def rewrite_command_line(line, root=ROOT):
    """Map published-package commands onto the checkout under test."""
    if PIP_INSTALL_RE.match(line):
        extras = "[pq]" if "[pq]" in line else ""
        return (
            "python3 -m pip install --no-deps --no-build-isolation "
            + shlex.quote(root + extras)
        )
    if PIPX_INSTALL_RE.match(line):
        return "python3 -c 'import botvow'"
    if UVX_BOTVOW_RE.match(line):
        return "botvow" + line[len("uvx botvow") :]
    if line.startswith("python3 -m venv "):
        return line
    return line


def rewrite_block(body, root=ROOT):
    out = []
    in_venv = False
    for raw in body.splitlines():
        stripped = raw.strip()
        if stripped.startswith("python3 -m venv "):
            in_venv = True
        if not stripped:
            out.append(raw)
            continue
        rewritten = rewrite_command_line(stripped, root)
        if in_venv and PIP_INSTALL_RE.match(stripped):
            runtime = shlex.quote(os.path.join(root, "requirements", "runtime.txt"))
            build = shlex.quote(os.path.join(root, "requirements", "ci-build.txt"))
            extras = "[pq]" if "[pq]" in stripped else ""
            rewritten = (
                "python3 -m pip install --require-hashes -r "
                + runtime
                + " && python3 -m pip install --require-hashes -r "
                + build
                + " && python3 -m pip install --no-deps --no-build-isolation "
                + shlex.quote(root + extras)
            )
        prefix = raw[: len(raw) - len(raw.lstrip())]
        out.append(prefix + rewritten)
    return "\n".join(out) + ("\n" if body.endswith("\n") else "")


def is_mcp_command(line):
    return bool(MCP_START_RE.match(line.strip()))


def mcp_argv(line):
    rewritten = rewrite_command_line(line.strip())
    if rewritten == "botvow" or rewritten == "uvx botvow":
        return ["botvow"]
    return shlex.split(rewritten)


def run_mcp_initialize(argv, timeout=10, cwd=ROOT, env=None):
    proc = subprocess.Popen(
        argv,
        cwd=cwd,
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    request = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "botvow-doc-test", "version": "0"},
        },
    }
    payload = (json.dumps(request, separators=(",", ":")) + "\n").encode("utf-8")
    try:
        stdout, stderr = proc.communicate(payload, timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        stdout, stderr = proc.communicate()
        # A stdio server stays up after initialize. Read whatever arrived.
        if stdout:
            return _parse_mcp_initialize(stdout, stderr, argv)
        raise CheckError(
            f"{' '.join(argv)}: MCP initialize timed out after {timeout}s"
        ) from None
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate()
    return _parse_mcp_initialize(stdout, stderr, argv)


def _parse_mcp_initialize(stdout, stderr, argv):
    text = stdout.decode("utf-8", "replace") if isinstance(stdout, bytes) else stdout
    err = stderr.decode("utf-8", "replace") if isinstance(stderr, bytes) else stderr
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.lower().startswith("content-length:"):
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        result = msg.get("result") if isinstance(msg, dict) else None
        if isinstance(result, dict) and result.get("serverInfo", {}).get("name"):
            return result
        if isinstance(msg, dict) and msg.get("id") == 1 and "result" in msg:
            return msg["result"]
    # Content-Length framing: find a JSON object in the buffer.
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        try:
            msg = json.loads(text[start : end + 1])
        except json.JSONDecodeError:
            msg = None
        if isinstance(msg, dict) and isinstance(msg.get("result"), dict):
            return msg["result"]
    raise CheckError(
        f"{' '.join(argv)}: MCP initialize did not return a result. "
        f"stdout={text!r} stderr={err!r}"
    )


def run_python_block(body, timeout, cwd, env):
    """Run a marked Python snippet with the checkout tools on PYTHONPATH."""
    env = dict(env)
    tools = os.path.join(cwd, "tools")
    env["PYTHONPATH"] = tools + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.run(
        [sys.executable, "-c", body],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return proc


def run_shell_block(body, timeout, cwd, env):
    script = "set -euo pipefail\n" + body
    proc = subprocess.run(
        ["bash", "-c", script],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return proc


def run_marked_block(block, root=ROOT, env=None):
    mode = block["mode"]
    if mode == "skip":
        return {"status": "skipped", "block": block}
    lang = block["lang"]
    timeout = block["timeout"] or (15 if mode == "mcp" else 120)
    env = dict(os.environ if env is None else env)
    local_bin = os.path.join(os.path.expanduser("~"), ".local", "bin")
    env["PATH"] = local_bin + os.pathsep + env.get("PATH", "")
    if lang in {"python", "py"}:
        if mode == "reject":
            raise CheckError(
                f"{block['source']}:{block['line']}: python doc-test blocks use mode ok"
            )
        try:
            proc = run_python_block(block["body"], timeout=timeout, cwd=root, env=env)
        except subprocess.TimeoutExpired as exc:
            raise CheckError(
                f"{block['source']}:{block['line']}: timed out after {timeout}s"
            ) from exc
        output = (proc.stdout or "") + (proc.stderr or "")
        if proc.returncode != 0:
            raise CheckError(
                f"{block['source']}:{block['line']}: exit {proc.returncode}\n{output}"
            )
        return {"status": "ok", "block": block, "returncode": 0}
    if lang and lang not in {"bash", "sh", "shell", "console"}:
        raise CheckError(
            f"{block['source']}:{block['line']}: doc-test block language {lang!r} is not a shell"
        )
    lines = command_lines(block["body"])
    if mode == "mcp" or (lines and all(is_mcp_command(line) for line in lines)):
        results = []
        for line in lines:
            argv = mcp_argv(line)
            results.append(run_mcp_initialize(argv, timeout=timeout, cwd=root, env=env))
        return {"status": "ok", "block": block, "mcp": results}

    rewritten = rewrite_block(block["body"], root)
    if mode == "reject":
        return run_reject_block(block, rewritten, timeout, root, env)
    try:
        proc = run_shell_block(rewritten, timeout=timeout, cwd=root, env=env)
    except subprocess.TimeoutExpired as exc:
        raise CheckError(
            f"{block['source']}:{block['line']}: timed out after {timeout}s"
        ) from exc
    output = (proc.stdout or "") + (proc.stderr or "")
    if proc.returncode != 0:
        raise CheckError(
            f"{block['source']}:{block['line']}: exit {proc.returncode}\n{output}"
        )
    return {"status": "ok", "block": block, "returncode": 0}


def looks_like_rejection(output):
    return "REJECTED" in output or "[BV-" in output


def run_reject_block(block, rewritten, timeout, root, env):
    """Run a documented failure reproduction.

    Setup lines may exit 0. Each verify or check-mandate line must fail and
    print REJECTED or a [BV-…] code. Some load errors print the code on
    stderr without the REJECTED banner.
    """
    outputs = []
    saw_failure = False
    for line in command_lines(rewritten):
        try:
            proc = subprocess.run(
                ["bash", "-c", line],
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise CheckError(
                f"{block['source']}:{block['line']}: timed out after {timeout}s"
            ) from exc
        output = (proc.stdout or "") + (proc.stderr or "")
        outputs.append(output)
        is_check = " verify " in f" {line} " or " check-mandate " in f" {line} "
        if is_check:
            if proc.returncode == 0:
                raise CheckError(
                    f"{block['source']}:{block['line']}: expected rejection, exit 0\n{output}"
                )
            if not looks_like_rejection(output):
                raise CheckError(
                    f"{block['source']}:{block['line']}: expected REJECTED or [BV-…] in output\n{output}"
                )
            saw_failure = True
        elif proc.returncode != 0:
            raise CheckError(
                f"{block['source']}:{block['line']}: setup command failed\n{output}"
            )
    if not saw_failure:
        raise CheckError(
            f"{block['source']}:{block['line']}: reject block has no verify/check-mandate command"
        )
    return {"status": "ok", "block": block, "returncode": 1, "output": "".join(outputs)}


def run_repo_commands(root=ROOT):
    blocks = extract_repo_commands(root)
    if not blocks:
        raise CheckError("no <!-- doc-test --> blocks found")
    ran = 0
    for block in blocks:
        result = run_marked_block(block, root=root)
        ran += 0 if result["status"] == "skipped" else 1
        print(
            f"DOC-TEST {result['status'].upper()} {block['source']}:{block['line']} "
            f"mode={block['mode']}"
        )
    print(f"DOC COMMANDS OK {ran}")
    return ran


def github_slug(text):
    text = re.sub(r"<[^>]+>", "", text)
    text = text.strip().lower()
    text = re.sub(r"[^\w\- ]+", "", text, flags=re.UNICODE)
    text = text.replace(" ", "-")
    return text


def unique_slugs(headings):
    seen = {}
    slugs = []
    for heading in headings:
        base = github_slug(heading)
        count = seen.get(base, 0)
        slug = base if count == 0 else f"{base}-{count}"
        seen[base] = count + 1
        slugs.append(slug)
    return slugs


def markdown_anchors(text):
    stripped = FENCE_SPLIT_RE.sub("", text)
    headings = [match.group(2) for match in HEADING_RE.finditer(stripped)]
    anchors = set(unique_slugs(headings))
    anchors.update(HTML_ID_RE.findall(stripped))
    return anchors


class _HTMLAnchorParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = set()
        self.links = []

    def handle_starttag(self, tag, attrs):
        mapping = {key.lower(): value for key, value in attrs if value is not None}
        for key in ("id", "name"):
            if mapping.get(key):
                self.ids.add(mapping[key])
        for key in ("href", "src"):
            if mapping.get(key):
                self.links.append(mapping[key])


def parse_html(text):
    parser = _HTMLAnchorParser()
    parser.feed(text)
    parser.close()
    return parser


def html_anchors(text):
    return parse_html(text).ids


def strip_md_code(text):
    text = FENCE_SPLIT_RE.sub("", text)
    text = re.sub(r"`[^`]*`", "", text)
    return text


def extract_markdown_links(text):
    cleaned = strip_md_code(text)
    links = [match.group(1) for match in MD_LINK_RE.finditer(cleaned)]
    links.extend(match.group(2) for match in MD_REF_DEF_RE.finditer(cleaned))
    links.extend(HTML_ATTR_RE.findall(cleaned))
    for match in BARE_URL_RE.finditer(cleaned):
        links.append(match.group(0).rstrip(".,;:"))
    # Keep order, drop duplicates introduced by markdown links that also match bare URLs.
    seen = set()
    unique = []
    for link in links:
        if link not in seen:
            seen.add(link)
            unique.append(link)
    return unique


def extract_html_links(text):
    return parse_html(text).links


def split_url(url):
    parsed = urllib.parse.urlsplit(url)
    return parsed


def is_external(url):
    parsed = split_url(url)
    if parsed.scheme in {"http", "https"}:
        host = (parsed.hostname or "").lower()
        if host in {"botvow.org", "www.botvow.org"}:
            return False
        if url.startswith(GITHUB_REPO):
            mapped, _, _ = map_special_url(url)
            return mapped is None
        return True
    return False


def is_skipped_url(url):
    if not url or url.startswith("#"):
        return False
    parsed = split_url(url)
    return parsed.scheme in SKIP_SCHEMES


def docs_files(root=ROOT):
    files = [
        os.path.join(root, "README.md"),
        os.path.join(root, "CONTRIBUTING.md"),
        os.path.join(root, "AGENTS.md"),
        os.path.join(root, "llms.txt"),
        os.path.join(root, "docs", "llms.txt"),
    ]
    docs = os.path.join(root, "docs")
    for dirpath, dirnames, filenames in os.walk(docs):
        dirnames[:] = [name for name in dirnames if name not in {".git", "__pycache__"}]
        for name in filenames:
            if name.endswith(".md") or name.endswith(".html"):
                files.append(os.path.join(dirpath, name))
    return files


def file_anchors(path):
    if not os.path.isfile(path):
        return set()
    text = read_text(path)
    if path.endswith(".md"):
        return markdown_anchors(text)
    if path.endswith(".html"):
        return html_anchors(text)
    return set()


def candidate_paths(base_dir, target, from_site):
    target = urllib.parse.unquote(target)
    if target.startswith("/"):
        if from_site:
            rel = target.lstrip("/")
            # Site HTML lives under docs/, which is the botvow.org document root.
            joined = os.path.normpath(os.path.join(SITE_ROOT, rel))
        else:
            joined = os.path.normpath(os.path.join(ROOT, target.lstrip("/")))
    else:
        joined = os.path.normpath(os.path.join(base_dir, target))
    candidates = [joined]
    if os.path.isdir(joined):
        candidates.append(os.path.join(joined, "index.html"))
        candidates.append(os.path.join(joined, "README.md"))
    elif not os.path.splitext(joined)[1]:
        candidates.append(joined + ".html")
        candidates.append(os.path.join(joined, "index.html"))
    return candidates


def map_special_url(url):
    """Map botvow.org and this-repo GitHub URLs onto local files."""
    if url.startswith(SITE_ORIGIN):
        parsed = split_url(url)
        path = parsed.path or "/"
        fragment = parsed.fragment
        local = os.path.normpath(os.path.join(SITE_ROOT, path.lstrip("/")))
        return local, fragment, True
    if url.startswith(GITHUB_REPO):
        parsed = split_url(url)
        fragment = parsed.fragment
        parts = [part for part in parsed.path.split("/") if part]
        # /Santiago1971/botvow
        if len(parts) <= 2:
            return ROOT, fragment, False
        # /Santiago1971/botvow/blob/main/PATH or tree/main/PATH
        if len(parts) >= 4 and parts[2] in {"blob", "tree"}:
            local = os.path.normpath(os.path.join(ROOT, "/".join(parts[4:])))
            return local, fragment, False
        return None, fragment, False
    return None, "", False


def resolve_internal(url, source_path, root=ROOT):
    source_path = os.path.abspath(source_path)
    from_site = source_path.startswith(os.path.abspath(os.path.join(root, "docs"))) and source_path.endswith(
        ".html"
    )
    fragment = ""
    mapped, mapped_fragment, mapped_site = map_special_url(url)
    if mapped is not None:
        target_path = mapped
        fragment = mapped_fragment
        if os.path.isdir(target_path):
            index = os.path.join(target_path, "index.html")
            if os.path.isfile(index):
                target_path = index
        if not os.path.exists(target_path):
            # Directory URLs on the site omit index.html.
            if os.path.isfile(target_path + ".html"):
                target_path = target_path + ".html"
            elif os.path.isdir(mapped):
                target_path = mapped
            else:
                raise CheckError(f"{relpath(source_path, root)}: missing {url}")
        if fragment:
            check_fragment(target_path if os.path.isfile(target_path) else source_path, fragment, url, source_path, root)
        return target_path

    parsed = split_url(url)
    fragment = parsed.fragment
    path = parsed.path
    if path == "":
        target_path = source_path
    else:
        base_dir = os.path.dirname(source_path)
        found = None
        for candidate in candidate_paths(base_dir, path, from_site):
            if os.path.exists(candidate):
                found = candidate
                break
        if found is None:
            raise CheckError(f"{relpath(source_path, root)}: missing {url}")
        target_path = found
        if os.path.isdir(target_path):
            index = os.path.join(target_path, "index.html")
            readme = os.path.join(target_path, "README.md")
            if from_site and os.path.isfile(index):
                target_path = index
            elif os.path.isfile(readme):
                target_path = readme
    if fragment:
        check_fragment(target_path, fragment, url, source_path, root)
    return target_path


def check_fragment(target_path, fragment, url, source_path, root):
    if fragment in {"", "#"}:
        return
    fragment = urllib.parse.unquote(fragment)
    if os.path.isdir(target_path):
        for name in ("index.html", "README.md"):
            candidate = os.path.join(target_path, name)
            if os.path.isfile(candidate):
                target_path = candidate
                break
    anchors = file_anchors(target_path)
    if fragment not in anchors:
        raise CheckError(
            f"{relpath(source_path, root)}: missing anchor {url} "
            f"(#{fragment} not in {relpath(target_path, root)})"
        )


def iter_file_links(path):
    text = read_text(path)
    if path.endswith(".html"):
        return extract_html_links(text)
    return extract_markdown_links(text)


def check_internal_links(root=ROOT):
    errors = []
    checked = 0
    for path in docs_files(root):
        for url in iter_file_links(path):
            url = url.strip()
            if not url or is_skipped_url(url):
                continue
            if url.startswith("#"):
                checked += 1
                try:
                    check_fragment(path, url[1:], url, path, root)
                except CheckError as exc:
                    errors.append(str(exc))
                continue
            if is_external(url):
                continue
            parsed = split_url(url)
            if parsed.scheme and parsed.scheme not in {"http", "https"}:
                continue
            checked += 1
            try:
                resolve_internal(url, path, root)
            except CheckError as exc:
                errors.append(str(exc))
    if errors:
        raise CheckError("internal link check failed:\n" + "\n".join(errors))
    print(f"INTERNAL LINKS OK {checked}")
    return checked


def host_allowed(url):
    host = (split_url(url).hostname or "").lower()
    return host in EXTERNAL_ALLOWLIST_HOSTS or any(
        host.endswith("." + allowed) for allowed in EXTERNAL_ALLOWLIST_HOSTS
    )


def fetch_external(url, timeout=15):
    headers = {
        "User-Agent": "Mozilla/5.0 (compatible; BotVow-docs-link-check/1.0)",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }
    request = urllib.request.Request(url, method="GET", headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status
    except urllib.error.HTTPError as exc:
        return exc.code


def check_external_links(root=ROOT, timeout=15):
    seen = []
    errors = []
    skipped = []
    for path in docs_files(root):
        for url in iter_file_links(path):
            url = url.strip()
            if not is_external(url):
                continue
            if url in seen:
                continue
            seen.append(url)
            if host_allowed(url):
                skipped.append(url)
                print(f"EXTERNAL SKIP {url}")
                continue
            try:
                status = fetch_external(url, timeout=timeout)
            except Exception as exc:
                errors.append(f"{relpath(path, root)}: {url} ({exc})")
                print(f"EXTERNAL FAIL {url} ({exc})")
                continue
            if status == 429:
                skipped.append(url)
                print(f"EXTERNAL SKIP {url} (HTTP 429)")
                continue
            if status >= 400:
                errors.append(f"{relpath(path, root)}: {url} (HTTP {status})")
                print(f"EXTERNAL FAIL {url} (HTTP {status})")
            else:
                print(f"EXTERNAL OK {url} (HTTP {status})")
            time.sleep(0.05)
    if errors:
        raise CheckError("external link check failed:\n" + "\n".join(errors))
    print(f"EXTERNAL LINKS OK {len(seen) - len(skipped)} checked, {len(skipped)} skipped")
    return seen


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("extract", help="print marked documentation commands")
    sub.add_parser("commands", help="extract and run marked documentation commands")
    links = sub.add_parser("links", help="check documentation links")
    links.add_argument(
        "--external",
        action="store_true",
        help="check external http(s) links instead of internal links",
    )
    args = parser.parse_args(argv)
    try:
        if args.cmd == "extract":
            for block in extract_repo_commands():
                print(
                    f"{block['source']}:{block['line']} mode={block['mode']} lang={block['lang']}"
                )
                sys.stdout.write(block["body"])
                if not block["body"].endswith("\n"):
                    sys.stdout.write("\n")
            return 0
        if args.cmd == "commands":
            run_repo_commands()
            return 0
        if args.external:
            check_external_links()
        else:
            check_internal_links()
        return 0
    except CheckError as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
