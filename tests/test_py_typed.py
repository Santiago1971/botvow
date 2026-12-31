# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""The installed package ships the PEP 561 py.typed marker."""
import os
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")


class PyTypedMarkerTests(unittest.TestCase):
    def test_package_contains_py_typed(self):
        marker = os.path.join(ROOT, "tools", "botvow", "py.typed")
        self.assertTrue(os.path.isfile(marker), marker)

    def test_public_async_names_are_exported(self):
        import sys
        sys.path.insert(0, os.path.join(ROOT, "tools"))
        import botvow
        self.assertTrue(callable(botvow.averify))
        self.assertTrue(callable(botvow.asign))
        self.assertTrue(callable(botvow.averify_receipt_file))

    def test_built_wheel_contains_py_typed(self):
        import glob
        import subprocess
        import sys
        import tempfile
        import zipfile

        with tempfile.TemporaryDirectory(prefix="botvow-wheel-") as tmp:
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "pip",
                    "wheel",
                    "--no-deps",
                    "--no-build-isolation",
                    ROOT,
                    "-w",
                    tmp,
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            wheels = glob.glob(os.path.join(tmp, "botvow-*.whl"))
            self.assertEqual(len(wheels), 1, wheels)
            with zipfile.ZipFile(wheels[0]) as zf:
                names = zf.namelist()
            self.assertIn("botvow/py.typed", names)


if __name__ == "__main__":
    unittest.main()
