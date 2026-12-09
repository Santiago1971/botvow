# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Cross-language vectors (tests/vectors/manifest.json): Python must give the expected result for every
receipt, including the ones made in Node and in Chrome. botvow/0.2 entries need cryptography>=48."""
import json, os, sys, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))
import botvow as bv

VEC = os.path.join(HERE, "vectors")
with open(os.path.join(VEC, "manifest.json"), encoding="utf-8") as _f:
    MANIFEST = json.load(_f)["vectors"]

class VectorTests(unittest.TestCase):
    def test_every_vector(self):
        seen = 0
        for v in MANIFEST:
            with self.subTest(file=v["file"]):
                path = os.path.join(VEC, v["file"])
                self.assertTrue(os.path.exists(path), f"missing vector {v['file']}")
                log = bv.load_json(path)
                if log[0].get("spec") == "botvow/0.2" and not bv.has_mldsa():
                    errs = bv.verify(log)
                    self.assertTrue(errs and "needs ML-DSA-87" in errs[0], errs)  # never VERIFY OK without ML-DSA
                    continue
                errs = bv.verify(log)
                if v["python"] is None:
                    self.assertEqual(errs, [], v["file"])
                else:
                    self.assertTrue(any(v["python"] in e for e in errs), (v["file"], errs))
                seen += 1
        self.assertGreater(seen, 0)

    def test_made_by_three_implementations(self):
        made = {v["made_by"].split()[0] for v in MANIFEST}
        self.assertTrue({"python", "node", "chrome"} <= made, made)

    def test_example_v02_is_fixed_and_identical(self):
        with open(os.path.join(HERE, "..", "examples", "receipt-demo-v02.json"), "rb") as f: a = f.read()
        with open(os.path.join(HERE, "..", "docs", "examples", "receipt-demo-v02.json"), "rb") as f: b = f.read()
        self.assertEqual(a, b)
        log = json.loads(a)
        self.assertEqual({e["spec"] for e in log}, {"botvow/0.2"})
        if bv.has_mldsa():
            self.assertEqual(bv.verify(log), [])

if __name__ == "__main__":
    unittest.main()
