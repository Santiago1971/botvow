#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Fail if a private key is committed in this repository.

What is flagged
- Any file whose name ends with .key.json (BotVow private key files use this suffix).
- Any JSON document (a .json file, or a file whose text starts with { or [) that contains
  an object field named privkey or pq_privkey, at any depth. The field name is matched
  exactly, ignoring case. A string that merely contains those words is not a key.
- PEM private-key banners (PRIVATE KEY, RSA PRIVATE KEY, EC PRIVATE KEY,
  OPENSSH PRIVATE KEY, ENCRYPTED PRIVATE KEY). The banners are built in code so this
  file does not contain one.

Demo keys
tools/botvow.py derives the sample receipts' keys at runtime from published seed
strings (demo_key and demo_hybrid). Those seeds are not private key files, and the
comments there say the keys must never be used for a real vow. This check does not
read or special-case those functions.

There is no path whitelist. examples/ and tests/ are scanned like every other
directory. .git (version-control metadata), __pycache__, target (Cargo build
output), .venv (local virtualenv) and node_modules (local Node install) are not
walked; a key that is part of the tree is still seen in the working files.
Public keys and signatures inside receipts are not private key fields and are
not exceptions.

Usage: python3 tools/scan_private_keys.py [ROOT]
Exit 0 when nothing is found, 1 when something is.
"""
import json, os, sys

SKIP_DIR_NAMES = {".git", "__pycache__", "target", ".venv", "node_modules"}
PRIVATE_KEY_FIELDS = {"privkey", "pq_privkey"}

def _pem_private_banners():
    begin, tail = "-----BEGIN ", "-----"
    kinds = (
        "PRIVATE KEY",
        "RSA PRIVATE KEY",
        "EC PRIVATE KEY",
        "OPENSSH PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY",
    )
    return tuple(begin + kind + tail for kind in kinds)

def _json_private_fields(node, path="$"):
    hits = []
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(k, str) and k.lower() in PRIVATE_KEY_FIELDS:
                hits.append(f"{path}.{k}")
            hits.extend(_json_private_fields(v, f"{path}.{k}"))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            hits.extend(_json_private_fields(v, f"{path}[{i}]"))
    return hits

def _looks_like_json(text):
    stripped = text.lstrip("\ufeff \t\r\n")
    return stripped.startswith("{") or stripped.startswith("[")

def scan(root):
    """Return a list of human-readable findings. Paths are relative to root. No key material."""
    findings = []
    banners = _pem_private_banners()
    root = os.path.abspath(root)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIR_NAMES)
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            if name.lower().endswith(".key.json"):
                findings.append(f"{rel}: filename is a BotVow private key file (*.key.json)")
            try:
                with open(path, "rb") as fh:
                    raw = fh.read()
            except OSError as exc:
                findings.append(f"{rel}: could not read ({exc})")
                continue
            text = raw.decode("utf-8", errors="replace")
            for banner in banners:
                if banner in text:
                    findings.append(f"{rel}: PEM private key banner")
                    break
            is_json_name = name.lower().endswith(".json")
            if not is_json_name and not _looks_like_json(text):
                continue
            try:
                parsed = json.loads(text)
            except ValueError:
                continue
            hits = _json_private_fields(parsed)
            if hits:
                shown = ", ".join(hits[:8])
                findings.append(f"{rel}: BotVow private key field ({shown})")
    return findings

def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    here = os.path.dirname(os.path.abspath(__file__))
    root = argv[0] if argv else os.path.join(here, "..")
    findings = scan(root)
    if findings:
        print("private key material committed:", file=sys.stderr)
        for item in findings:
            print(" - " + item, file=sys.stderr)
        return 1
    print(f"no committed private keys under {os.path.abspath(root)}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
