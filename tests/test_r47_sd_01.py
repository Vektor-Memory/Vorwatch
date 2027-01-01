"""sd-01: vorwatch-goflow took tens of seconds on a short Go file of blank lines, carriage returns or a long import block"""
import os
import subprocess
import sys
import tempfile
import time
import unittest

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-goflow")


class GoflowBlankLines(unittest.TestCase):
    def run_on(self, text):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "main.go")
            with open(path, "w") as f:
                f.write(text)
            start = time.time()
            try:
                out = subprocess.run([sys.executable, BIN, path], capture_output=True, text=True, timeout=20)
            except subprocess.TimeoutExpired:
                self.fail("vorwatch-goflow did not finish in 20 s")
            self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
            return time.time() - start

    def test_blank_lines(self):
        self.assertLess(self.run_on("\n" * 20000), 3)

    def test_carriage_returns(self):
        self.assertLess(self.run_on("\r" * 20000), 3)

    def test_import_block(self):
        self.assertLess(self.run_on("package main\nimport (\n" + "\n" * 3000 + ")\n"), 3)
        self.assertLess(self.run_on("package main\nimport (\n" + " " * 40000 + "\n)\n"), 3)

    def test_imports_still_read(self):
        import importlib.machinery, importlib.util
        here = os.path.dirname(BIN)
        sys.path.insert(0, here)
        loader = importlib.machinery.SourceFileLoader("vw_goflow_t", BIN)
        mod = importlib.util.module_from_spec(importlib.util.spec_from_loader("vw_goflow_t", loader))
        loader.exec_module(mod)
        self.assertIsNone(mod.self_test())


if __name__ == "__main__":
    unittest.main()
