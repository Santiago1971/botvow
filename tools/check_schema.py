#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Validate every entry of a BotVow log against its JSON schema (needs: pip install jsonschema).

botvow/0.1 entries use schema/record.schema.json; botvow/0.2 entries use schema/record-0.2.schema.json.
Shape only: signatures, kid binding and the chain are checked by tools/botvow.py verify."""
import json, os, sys
import jsonschema
HERE = os.path.dirname(os.path.abspath(__file__))
SCHEMAS = {
    "botvow/0.1": "record.schema.json",
    "botvow/0.2": "record-0.2.schema.json",
    "botvow/0.3": "record-0.3.schema.json",
}
def schema_for(spec):
    name = SCHEMAS.get(spec)
    if not name:
        raise SystemExit(f"unknown spec {spec!r}: no schema for it")
    return json.load(open(os.path.join(HERE, "..", "schema", name), encoding="utf-8"))
path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "examples", "bot2bot-log.json")
log = json.load(open(path, encoding="utf-8"))
spec = log[0].get("spec") if log and isinstance(log[0], dict) else None
schema = schema_for(spec)
for e in log:
    jsonschema.validate(e, schema)
print(f"schema OK ({spec}) for {len(log)} entries in {os.path.basename(path)}")
