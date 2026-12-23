# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Official Draft 2020-12 JSON Schemas for botvow/0.3 receipts and purchase payloads."""
import copy
import json
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")

RECEIPT_SCHEMA_PATH = os.path.join(ROOT, "schemas", "botvow-0.3.schema.json")
PURCHASE_SCHEMA_PATH = os.path.join(ROOT, "schemas", "purchase-mandate.schema.json")
RECEIPT_SCHEMA_DOCS = os.path.join(ROOT, "docs", "schemas", "botvow-0.3.schema.json")
PURCHASE_SCHEMA_DOCS = os.path.join(ROOT, "docs", "schemas", "purchase-mandate.schema.json")

RECEIPT_ID = "https://botvow.org/schemas/botvow-0.3.schema.json"
PURCHASE_ID = "https://botvow.org/schemas/purchase-mandate.schema.json"
DRAFT = "https://json-schema.org/draft/2020-12/schema"

# Structurally invalid botvow/0.3 files: mixed spec, forbidden content, or a
# purchase payload the profile rejects (wildcard allowlist, float amount).
STRUCTURALLY_INVALID_RECEIPTS = {
    os.path.join("conformance", "vectors", "v03-mixed-spec.json"),
    os.path.join("conformance", "vectors", "v03-forbidden-policy-override.json"),
    os.path.join("conformance", "vectors", "mandate-wildcard-allowlist.json"),
    os.path.join("conformance", "vectors", "mandate-result-float-amount.json"),
}

SCAN_DIRS = (
    os.path.join("conformance", "vectors"),
    "examples",
    os.path.join("docs", "examples"),
    os.path.join("docs", "verify", "examples"),
)


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def read_bytes(path):
    with open(path, "rb") as fh:
        return fh.read()


def json_files(rel_dir):
    base = os.path.join(ROOT, rel_dir)
    out = []
    for dirpath, _, files in os.walk(base):
        for name in files:
            if name.endswith(".json"):
                out.append(os.path.join(dirpath, name))
    return sorted(out)


def is_v03_receipt(data):
    return (
        isinstance(data, list)
        and data
        and isinstance(data[0], dict)
        and data[0].get("spec") == "botvow/0.3"
    )


def collect_payloads(obj, found):
    if isinstance(obj, dict):
        if "purchase_mandate" in obj:
            found.append(("purchase_mandate", obj["purchase_mandate"]))
        if "purchase_result" in obj:
            found.append(("purchase_result", obj["purchase_result"]))
        profile = obj.get("profile")
        if profile == "botvow-purchase-mandate/0.1":
            found.append(("purchase_mandate", obj))
        elif profile == "botvow-purchase-result/0.1":
            found.append(("purchase_result", obj))
        for value in obj.values():
            collect_payloads(value, found)
    elif isinstance(obj, list):
        for value in obj:
            collect_payloads(value, found)


def payload_is_structurally_invalid(kind, payload):
    if not isinstance(payload, dict):
        return True
    if kind == "purchase_mandate":
        for key in ("merchant_allowlist", "mcc_allowlist"):
            values = payload.get(key)
            if isinstance(values, list) and any(isinstance(item, str) and "*" in item for item in values):
                return True
        amount = payload.get("max_amount_minor")
        if isinstance(amount, float):
            return True
    if kind == "purchase_result":
        amount = payload.get("amount_minor")
        if isinstance(amount, float):
            return True
        currency = payload.get("currency")
        if not (isinstance(currency, str) and len(currency) == 3 and currency.isalpha() and currency.isupper()):
            return True
    return False


class SchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            from jsonschema import Draft202012Validator
            from referencing import Registry, Resource
        except ImportError:
            raise unittest.SkipTest("jsonschema not installed")
        cls.Draft202012Validator = Draft202012Validator
        cls.receipt_schema = load(RECEIPT_SCHEMA_PATH)
        cls.purchase_schema = load(PURCHASE_SCHEMA_PATH)
        registry = Registry().with_resources([
            (cls.receipt_schema["$id"], Resource.from_contents(cls.receipt_schema)),
            (cls.purchase_schema["$id"], Resource.from_contents(cls.purchase_schema)),
        ])
        cls.receipt_validator = Draft202012Validator(cls.receipt_schema, registry=registry)
        cls.purchase_validator = Draft202012Validator(cls.purchase_schema, registry=registry)
        cls.mandate_validator = Draft202012Validator(
            {"$ref": PURCHASE_ID + "#/$defs/PurchaseMandate"},
            registry=registry,
        )
        cls.result_validator = Draft202012Validator(
            {"$ref": PURCHASE_ID + "#/$defs/PurchaseResult"},
            registry=registry,
        )

    def assert_valid(self, validator, instance, label):
        errors = sorted(validator.iter_errors(instance), key=lambda e: list(e.path))
        self.assertEqual(errors, [], f"{label}: {errors[0].message}" if errors else label)

    def assert_invalid(self, validator, instance, label):
        errors = list(validator.iter_errors(instance))
        self.assertTrue(errors, f"{label} unexpectedly passed the schema")

    def test_schema_files_are_draft_2020_12(self):
        for path, schema, schema_id in (
            (RECEIPT_SCHEMA_PATH, self.receipt_schema, RECEIPT_ID),
            (PURCHASE_SCHEMA_PATH, self.purchase_schema, PURCHASE_ID),
        ):
            self.assertEqual(schema.get("$schema"), DRAFT, path)
            self.assertEqual(schema.get("$id"), schema_id, path)
            self.Draft202012Validator.check_schema(schema)
        self.assertIn("PurchaseMandate", self.purchase_schema["$defs"])
        self.assertIn("PurchaseResult", self.purchase_schema["$defs"])

    def test_schemas_and_docs_copies_are_identical(self):
        self.assertEqual(read_bytes(RECEIPT_SCHEMA_PATH), read_bytes(RECEIPT_SCHEMA_DOCS))
        self.assertEqual(read_bytes(PURCHASE_SCHEMA_PATH), read_bytes(PURCHASE_SCHEMA_DOCS))

    def test_valid_v03_receipts_pass(self):
        seen = 0
        for rel_dir in SCAN_DIRS:
            for path in json_files(rel_dir):
                rel = os.path.relpath(path, ROOT)
                data = load(path)
                if not is_v03_receipt(data):
                    continue
                if rel in STRUCTURALLY_INVALID_RECEIPTS:
                    self.assert_invalid(self.receipt_validator, data, rel)
                    continue
                self.assert_valid(self.receipt_validator, data, rel)
                seen += 1
        self.assertGreaterEqual(seen, 10, "expected valid botvow/0.3 receipts in the repository")

    def test_valid_purchase_payloads_pass(self):
        seen_mandate = seen_result = 0
        for rel_dir in (os.path.join("conformance", "vectors"), "examples", os.path.join("docs", "verify", "examples")):
            for path in json_files(rel_dir):
                rel = os.path.relpath(path, ROOT)
                found = []
                collect_payloads(load(path), found)
                for kind, payload in found:
                    validator = self.mandate_validator if kind == "purchase_mandate" else self.result_validator
                    if payload_is_structurally_invalid(kind, payload):
                        self.assert_invalid(validator, payload, f"{rel} {kind}")
                        self.assert_invalid(self.purchase_validator, payload, f"{rel} {kind} root")
                        continue
                    self.assert_valid(validator, payload, f"{rel} {kind}")
                    self.assert_valid(self.purchase_validator, payload, f"{rel} {kind} root")
                    if kind == "purchase_mandate":
                        seen_mandate += 1
                    else:
                        seen_result += 1
        self.assertGreaterEqual(seen_mandate, 1)
        self.assertGreaterEqual(seen_result, 1)

    def test_malformed_receipts_fail(self):
        valid = load(os.path.join(ROOT, "conformance", "vectors", "v03-valid-sealed-refs.json"))
        self.assert_valid(self.receipt_validator, valid, "v03-valid-sealed-refs")

        missing = copy.deepcopy(valid)
        del missing[0]["entry_hash"]
        self.assert_invalid(self.receipt_validator, missing, "missing entry_hash")

        wrong_type = copy.deepcopy(valid)
        wrong_type[1]["seq"] = "1"
        self.assert_invalid(self.receipt_validator, wrong_type, "seq as string")

        bad_spec = copy.deepcopy(valid)
        for entry in bad_spec:
            entry["spec"] = "botvow/0.2"
        self.assert_invalid(self.receipt_validator, bad_spec, "invalid protocol string")

        extra = copy.deepcopy(valid)
        extra[0]["protocol"] = "botvow/0.3"
        self.assert_invalid(self.receipt_validator, extra, "unknown protocol field")

        not_array = {"spec": "botvow/0.3", "entries": valid}
        self.assert_invalid(self.receipt_validator, not_array, "wrapper object")

        downgraded = load(os.path.join(ROOT, "conformance", "vectors", "v03-spec-downgraded.json"))
        self.assert_invalid(self.receipt_validator, downgraded, "v03-spec-downgraded")

    def test_malformed_purchase_payloads_fail(self):
        mandate = load(os.path.join(ROOT, "examples", "agent-purchase-mandate", "purchase-mandate.json"))
        result = load(os.path.join(ROOT, "conformance", "vectors", "mandate-result-valid.json"))
        result_payload = None
        found = []
        collect_payloads(result, found)
        for kind, payload in found:
            if kind == "purchase_result":
                result_payload = payload
        self.assertIsNotNone(result_payload)
        self.assert_valid(self.purchase_validator, mandate, "standalone mandate")
        self.assert_valid(self.purchase_validator, result_payload, "standalone result")

        missing = copy.deepcopy(mandate)
        del missing["mandate_id"]
        self.assert_invalid(self.purchase_validator, missing, "mandate missing mandate_id")

        float_amount = copy.deepcopy(mandate)
        float_amount["max_amount_minor"] = 50.5
        self.assert_invalid(self.purchase_validator, float_amount, "float max_amount_minor")

        bad_currency = copy.deepcopy(mandate)
        bad_currency["currency"] = "eur"
        self.assert_invalid(self.purchase_validator, bad_currency, "lowercase currency")

        bad_currency["currency"] = "EURO"
        self.assert_invalid(self.purchase_validator, bad_currency, "four-letter currency")

        wildcard = copy.deepcopy(mandate)
        wildcard["merchant_allowlist"] = ["*"]
        self.assert_invalid(self.purchase_validator, wildcard, "wildcard merchant_allowlist")

        no_list = copy.deepcopy(mandate)
        del no_list["merchant_allowlist"]
        del no_list["mcc_allowlist"]
        self.assert_invalid(self.purchase_validator, no_list, "missing allowlists")

        bad_profile = copy.deepcopy(mandate)
        bad_profile["profile"] = "botvow/0.3"
        self.assert_invalid(self.purchase_validator, bad_profile, "invalid mandate profile")

        result_float = copy.deepcopy(result_payload)
        result_float["amount_minor"] = 2400.5
        self.assert_invalid(self.purchase_validator, result_float, "float amount_minor")

        result_currency = copy.deepcopy(result_payload)
        result_currency["currency"] = "EU"
        self.assert_invalid(self.purchase_validator, result_currency, "short result currency")

        result_status = copy.deepcopy(result_payload)
        result_status["status"] = "paid"
        self.assert_invalid(self.purchase_validator, result_status, "unknown status")

        result_missing = copy.deepcopy(result_payload)
        del result_missing["mandate_entry_hash"]
        self.assert_invalid(self.purchase_validator, result_missing, "result missing mandate_entry_hash")

        secret = copy.deepcopy(mandate)
        secret["pan"] = "not-a-real-card"
        self.assert_invalid(self.purchase_validator, secret, "payment secret field")


if __name__ == "__main__":
    unittest.main()
