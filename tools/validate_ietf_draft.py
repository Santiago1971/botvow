#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Validate the BotVow Internet-Draft without submitting it.

Checks YAML frontmatter, required IETF sections, RFC 2119 / RFC 8174
boilerplate, citation/reference integrity, and fenced code blocks. When
kramdown-rfc and xml2rfc are installed, also compiles RFCXML v3 and fails
on unused references or compiler errors. Committed XML, TXT, HTML and
idnits output in docs/ietf/ are checked for filename, date and 72-column
text limits.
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
ARTIFACT_DIR = os.path.join(ROOT, "docs", "ietf")
DOCNAME = "draft-viana-botvow-receipts-00"

REQUIRED_FRONTMATTER = {
    "title": "BotVow Receipts: Co-signed Hash-Chained Records of Agent Agreements",
    "abbrev": "BotVow Receipts",
    "docname": "draft-viana-botvow-receipts-00",
    "category": "info",
    "submissiontype": "independent",
    "ipr": "trust200902",
    "area": "Security",
    "date": "2027-01-01",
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
    if "package version 0.6.1" not in text:
        errors.append("draft must name BotVow package version 0.6.1")
    if "RFC 7942" not in text and "{{RFC7942}}" not in text:
        errors.append("draft must include an RFC 7942 Implementation Status section")
    if "please remove this section before publication" not in text.lower():
        errors.append("draft must include the RFC 7942 note to the RFC Editor")
    if "This document has no IANA actions." not in text:
        errors.append("IANA Considerations must state that this document has no IANA actions")
    if "https://botvow.org/verify/" not in text:
        errors.append("draft must name the browser verifier at https://botvow.org/verify/")
    if "6.6/10" not in text or "2026-12-30" not in text:
        errors.append("draft must record the OpenSSF Scorecard result 6.6/10 on 2026-12-30")
    if ".intoto.jsonl" not in text:
        errors.append("draft must mention the .intoto.jsonl provenance assets")
    if "0.3.3" in text:
        errors.append("draft still mentions package version 0.3.3")

    banned = (
        "blockchain",
        "web3",
        "Grátis",
        "Gratuit",
        "Gratis",
        "Versão de teste",
        "Test version",
        "Version de test",
        "fait maison",
        "partner",
        "endorsed",
        "certified",
    )
    lower = text.lower()
    for word in banned:
        haystack = lower if word.islower() else text
        needle = word.lower() if word.islower() else word
        if needle in haystack:
            errors.append(f"draft contains forbidden wording: {word}")
    if re.search(r"\bFree\b", text) or re.search(r"\bGratis\b", text) or re.search(r"\bGratuit\b", text):
        errors.append("draft contains forbidden wording: Free/Gratis/Gratuit")

    return errors


def _strip_line_pis(xml_text):
    return re.sub(r"<\?line[^?]*\?>\n?", "", xml_text)


def compile_to_dir(path, dest_dir):
    kramdown = shutil.which("kramdown-rfc")
    xml2rfc = shutil.which("xml2rfc")
    if not kramdown or not xml2rfc:
        return [], "kramdown-rfc/xml2rfc not installed; markdown checks only"
    errors = []
    xml_path = os.path.join(dest_dir, f"{DOCNAME}.xml")
    txt_path = os.path.join(dest_dir, f"{DOCNAME}.txt")
    html_path = os.path.join(dest_dir, f"{DOCNAME}.html")
    mongrel_path = os.path.join(dest_dir, f"{DOCNAME}.mongrel.xml")
    compiled = subprocess.run(
        [kramdown, "-3", path],
        cwd=dest_dir,
        capture_output=True,
        text=True,
    )
    if compiled.returncode != 0:
        errors.append("kramdown-rfc failed: " + (compiled.stderr or compiled.stdout))
        return errors, "compile failed"
    with open(mongrel_path, "w", encoding="utf-8") as fh:
        fh.write(compiled.stdout)
    leftover = compiled.stderr or ""
    if "sections left" in leftover:
        errors.append("kramdown-rfc left unused sections: " + leftover.strip())
    converted = subprocess.run(
        [xml2rfc, "--v2v3", mongrel_path],
        cwd=dest_dir,
        capture_output=True,
        text=True,
    )
    combined = (converted.stdout or "") + (converted.stderr or "")
    v2v3_path = os.path.join(dest_dir, f"{DOCNAME}.mongrel.v2v3.xml")
    if converted.returncode != 0 or not os.path.isfile(v2v3_path):
        errors.append("xml2rfc --v2v3 failed: " + combined)
        return errors, "compile failed"
    with open(xml_path, "w", encoding="utf-8") as fh:
        fh.write(_strip_line_pis(read(v2v3_path)))
    rendered = subprocess.run(
        [xml2rfc, "--v3", xml_path, "--text", "--html", "--path", dest_dir],
        cwd=dest_dir,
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
        if DOCNAME not in rendered_text:
            errors.append("compiled draft is missing the docname")
        if "1 January 2027" not in rendered_text:
            errors.append("compiled draft is missing the 1 January 2027 date")
        long_lines = [
            f"line {i} has {len(line)} columns"
            for i, line in enumerate(rendered_text.splitlines(), 1)
            if len(line) > 72
        ]
        if long_lines:
            errors.append("TXT lines over 72 columns: " + "; ".join(long_lines[:8]))
    if not os.path.isfile(html_path):
        errors.append("xml2rfc did not write the HTML output")
    for scratch in (mongrel_path, v2v3_path):
        if os.path.isfile(scratch):
            os.remove(scratch)
    return errors, "compiled RFCXML v3"


def compile_draft(path=DRAFT):
    kramdown = shutil.which("kramdown-rfc")
    xml2rfc = shutil.which("xml2rfc")
    if not kramdown or not xml2rfc:
        return [], "kramdown-rfc/xml2rfc not installed; markdown checks only"
    with tempfile.TemporaryDirectory(prefix="botvow-ietf-") as tmp:
        return compile_to_dir(path, tmp)


def validate_artifacts(directory=ARTIFACT_DIR):
    errors = []
    required = (
        f"{DOCNAME}.xml",
        f"{DOCNAME}.txt",
        f"{DOCNAME}.html",
        f"idnits-{DOCNAME}.txt",
    )
    for name in required:
        path = os.path.join(directory, name)
        if not os.path.isfile(path):
            errors.append(f"missing committed artifact docs/ietf/{name}")
    xml_path = os.path.join(directory, f"{DOCNAME}.xml")
    txt_path = os.path.join(directory, f"{DOCNAME}.txt")
    html_path = os.path.join(directory, f"{DOCNAME}.html")
    idnits_path = os.path.join(directory, f"idnits-{DOCNAME}.txt")
    if os.path.isfile(xml_path):
        xml_text = read(xml_path)
        if f'docName="{DOCNAME}"' not in xml_text:
            errors.append("committed XML is missing the docName")
        if 'version="3"' not in xml_text:
            errors.append("committed XML is not RFCXML version 3")
        if "<spanx" in xml_text or "<list " in xml_text:
            errors.append("committed XML still uses deprecated RFCXML v2 elements")
        if 'year="2027"' not in xml_text or 'month="January"' not in xml_text:
            errors.append("committed XML is missing the January 2027 date")
        if "hmv@mail.grokbot.com" not in xml_text:
            errors.append("committed XML is missing the author email")
    if os.path.isfile(txt_path):
        txt = read(txt_path)
        if DOCNAME not in txt:
            errors.append("committed TXT is missing the docname")
        if "1 January 2027" not in txt:
            errors.append("committed TXT is missing the 1 January 2027 date")
        if "Expires: 5 July 2027" not in txt:
            errors.append("committed TXT expiry is not 5 July 2027")
        if "This document has no IANA actions." not in txt:
            errors.append("committed TXT is missing the IANA no-actions statement")
        long_lines = [
            f"line {i} has {len(line)} columns"
            for i, line in enumerate(txt.splitlines(), 1)
            if len(line) > 72
        ]
        if long_lines:
            errors.append("committed TXT lines over 72 columns: " + "; ".join(long_lines[:8]))
    if os.path.isfile(html_path):
        html = read(html_path)
        if DOCNAME not in html:
            errors.append("committed HTML is missing the docname")
    if os.path.isfile(idnits_path):
        report = read(idnits_path)
        if "3.4.0" not in report:
            errors.append("committed idnits output does not record version 3.4.0")
        if re.search(r"\bERROR\b", report) and "0 errors" not in report.lower():
            # The captured CLI report uses severity headings; fail only on an
            # ERRORS block from idnits 3.x.
            if "nits of" in report and "error severity" in report:
                errors.append("committed idnits output still reports errors")
    return errors


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    path = argv[0] if argv else DRAFT
    errors = validate_markdown(path)
    compile_errors, compile_status = compile_draft(path)
    errors.extend(compile_errors)
    errors.extend(validate_artifacts())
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
