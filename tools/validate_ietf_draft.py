#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Validate the BotVow Internet-Draft markdown without submitting it.

Checks YAML frontmatter, required IETF sections, RFC 2119 / RFC 8174
boilerplate, citation/reference integrity, and fenced code blocks. When
kramdown-rfc and xml2rfc are installed, also compiles RFCXML v3 and fails
on unused references or compiler errors. Generated XML/TXT stay out of git.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DRAFT = os.path.join(ROOT, "docs", "ietf", "draft-viana-botvow-receipts-00.md")

REQUIRED_FRONTMATTER = {
    "title": "BotVow Receipts: Co-signed Hash-Chained Records of Agent Agreements",
    "abbrev": "BotVow Receipts",
    "docname": "draft-viana-botvow-receipts-00",
    "category": "info",
    "submissiontype": "independent",
    "ipr": "trust200902",
    "area": "Security",
}

REQUIRED_SECTIONS = (
    "# Introduction",
    "# Requirements Language",
    "# Terminology",
    "# Data Model",
    "# Canonicalization",
    "# Signatures and Hash Chaining",
    "# Bilateral Receipts",
    "# Offline Verification",
    "# Revocation",
    "# Optional Detached RFC 3161 Timestamp Sidecar",
    "# Privacy Considerations",
    "# Security Considerations",
    "# IANA Considerations",
)

REQUIRED_NORMATIVE = (
    "RFC2119",
    "RFC8174",
    "RFC8032",
    "RFC8785",
    "RFC3161",
    "FIPS180",
    "FIPS204",
    "RFC3339",
    "RFC8259",
    "RFC4648",
)

CITE_RE = re.compile(r"\{\{([^}]+)\}\}")
HEADING_ANCHOR_RE = re.compile(r"\{#([A-Za-z0-9_-]+)\}")


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def split_frontmatter(text):
    if not text.startswith("---\n"):
        raise ValueError("draft must start with YAML frontmatter")
    end = text.find("\n--- ", 4)
    if end < 0:
        raise ValueError("YAML frontmatter is not closed")
    return text[4:end], text[end + 1 :]


def yaml_scalar(block, key):
    match = re.search(rf"^{re.escape(key)}:\s*(.+)$", block, re.M)
    if not match:
        return None
    value = match.group(1).strip()
    if value.startswith('"') and value.endswith('"'):
        return value[1:-1]
    return value


def declared_refs(block, section):
    match = re.search(rf"^{section}:\n((?:[ \t].*\n)+)", block, re.M)
    if not match:
        return set()
    names = set()
    for line in match.group(1).splitlines():
        item = re.match(r"^  ([A-Za-z0-9][A-Za-z0-9._-]*):\s*$", line)
        if item:
            names.add(item.group(1))
    return names


def citations(body):
    found = set()
    for raw in CITE_RE.findall(body):
        found.add(raw.split("#", 1)[0].strip())
    return found


def anchors(body):
    return set(HEADING_ANCHOR_RE.findall(body))


def unbalanced_fences(text):
    fences = [line for line in text.splitlines() if line.startswith("~~~") or line.startswith("```")]
    return len(fences) % 2 != 0


def validate_markdown(path=DRAFT):
    errors = []
    text = read(path)
    try:
        front, body = split_frontmatter(text)
    except ValueError as exc:
        return [str(exc)]

    for key, expected in REQUIRED_FRONTMATTER.items():
        got = yaml_scalar(front, key)
        if got != expected:
            errors.append(f"frontmatter {key}: expected {expected!r}, got {got!r}")

    if "name: Helder Viana" not in front:
        errors.append("author name Helder Viana is missing")
    if "email: hmv@mail.grokbot.com" not in front:
        errors.append("author email hmv@mail.grokbot.com is missing")
    if "{::boilerplate bcp14-tagged}" not in body:
        errors.append("RFC 2119 / RFC 8174 boilerplate {::boilerplate bcp14-tagged} is missing")
    if "--- abstract" not in text or "--- middle" not in text or "--- back" not in text:
        errors.append("draft must contain --- abstract, --- middle and --- back")
    if "--- note" in text:
        errors.append("--- note is dropped by kramdown-rfc; put that text in the Introduction")

    for heading in REQUIRED_SECTIONS:
        if heading not in body:
            errors.append(f"missing section {heading}")

    normative = declared_refs(front, "normative")
    informative = declared_refs(front, "informative")
    declared = normative | informative
    cited = citations(body)
    internal = anchors(body)
    boilerplate_refs = {"RFC2119", "RFC8174"} if "{::boilerplate bcp14-tagged}" in body else set()

    for name in REQUIRED_NORMATIVE:
        if name not in normative and name not in boilerplate_refs:
            errors.append(f"normative reference {name} is not declared")

    for cite in sorted(cited):
        if cite in declared or cite in internal or cite in boilerplate_refs:
            continue
        errors.append(f"citation {{{{{cite}}}}} does not resolve to a declared reference or anchor")

    used = cited | boilerplate_refs
    for name in sorted(declared):
        if name not in used:
            errors.append(f"declared reference {name} is never cited")

    if unbalanced_fences(text):
        errors.append("unbalanced fenced code blocks")

    if "botvow/0.3" not in body:
        errors.append("draft must describe botvow/0.3")
    if "ML-DSA-87" not in body or "Ed25519" not in body:
        errors.append("draft must describe hybrid Ed25519 + ML-DSA-87")
    if "package version 0.5.1" not in text:
        errors.append("draft must name BotVow package version 0.5.1")
    if "RFC 7942" not in text and "{{RFC7942}}" not in text:
        errors.append("draft must include an RFC 7942 Implementation Status section")
    if "please remove this section before publication" not in text.lower():
        errors.append("draft must include the RFC 7942 note to the RFC Editor")
    if "0.3.3" in text:
        errors.append("draft still mentions package version 0.3.3")

    banned = (
        "blockchain",
        "web3",
        "Grátis",
        "Gratuit",
        "Versão de teste",
        "Test version",
        "Version de test",
        "fait maison",
    )
    lower = text.lower()
    for word in banned:
        haystack = lower if word.islower() else text
        needle = word.lower() if word.islower() else word
        if needle in haystack:
            errors.append(f"draft contains forbidden wording: {word}")

    return errors


def compile_draft(path=DRAFT):
    kramdown = shutil.which("kramdown-rfc")
    xml2rfc = shutil.which("xml2rfc")
    if not kramdown or not xml2rfc:
        return [], "kramdown-rfc/xml2rfc not installed; markdown checks only"
    errors = []
    with tempfile.TemporaryDirectory(prefix="botvow-ietf-") as tmp:
        xml_path = os.path.join(tmp, "draft-viana-botvow-receipts-00.xml")
        txt_path = os.path.join(tmp, "draft-viana-botvow-receipts-00.txt")
        compiled = subprocess.run(
            [kramdown, path],
            cwd=tmp,
            capture_output=True,
            text=True,
        )
        if compiled.returncode != 0:
            errors.append("kramdown-rfc failed: " + (compiled.stderr or compiled.stdout))
            return errors, "compile failed"
        with open(xml_path, "w", encoding="utf-8") as fh:
            fh.write(compiled.stdout)
        leftover = compiled.stderr or ""
        if "sections left" in leftover:
            errors.append("kramdown-rfc left unused sections: " + leftover.strip())
        rendered = subprocess.run(
            [xml2rfc, "--v3", xml_path, "--text", "-o", txt_path],
            cwd=tmp,
            capture_output=True,
            text=True,
        )
        combined = (rendered.stdout or "") + (rendered.stderr or "")
        if rendered.returncode != 0:
            errors.append("xml2rfc failed: " + combined)
        if "Unused reference" in combined:
            errors.append(combined.strip())
        if os.path.isfile(txt_path):
            rendered_text = read(txt_path)
            if "BCP 14" not in rendered_text or "[RFC2119]" not in rendered_text:
                errors.append("compiled draft is missing the RFC 2119 / RFC 8174 boilerplate")
            if "draft-viana-botvow-receipts-00" not in rendered_text:
                errors.append("compiled draft is missing the docname")
    return errors, "compiled RFCXML v3"


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    path = argv[0] if argv else DRAFT
    errors = validate_markdown(path)
    compile_errors, compile_status = compile_draft(path)
    errors.extend(compile_errors)
    if errors:
        print("IETF DRAFT INVALID")
        for err in errors:
            print("-", err)
        return 1
    print("IETF DRAFT OK")
    print(compile_status)
    return 0


if __name__ == "__main__":
    sys.exit(main())
