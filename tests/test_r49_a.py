#!/usr/bin/env python3
"""Secrets written over lines, behind a call's own arguments or in a tuple were printed. Synthetic text only."""
import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_r49", os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


vwc = load("vorwatch-cloud")
V = "Zq7Fake" + "Val9xKp2"


class T(unittest.TestCase):
    def test_masked(self):
        for text in ('os.getenv(\n    "DB_PASS",\n    default="V!")', 'os.getenv(\n    \'DB_PASS\',  # the db\n    "V!")',
                     'os.getenv("REDIS_PW", "V!")', 'password = (\n    # default\n    "V!"\n)',
                     'hmac.compare_digest(request.headers.get("X-Token", ""), "V!")',
                     'hmac.compare_digest(request.headers.get("X-Token", "").encode(), b"V!")',
                     "crypto.timingSafeEqual(Buffer.from(req.headers['x-token'] || ''), Buffer.from('V!'))",
                     'secure_compare(\n  token, "V!")', 'tokens = ("a", "V!")', 'passwords = List.of("V!", "V!")',
                     'api_keys = new String[]{"V!"}', 'const tokens = [\n  `V!`,\n];'):
            for f in (vwc.redact_secrets, vwc.redact):
                out = f(text.replace("V!", V))
                self.assertNotIn(V, out, text)
                self.assertEqual(out.count("\n"), text.count("\n"), text)

    def test_kept(self):
        for keep in ('x = array("if"); y = "abc123"', 'items = List.of("abc123")'):
            self.assertEqual(vwc.redact_secrets(keep), keep)

    def test_fast(self):
        for unit in ('token = (', 'secure_compare(token, x.get("a",', 'password = (\n#', 'compare_digest(\n', 'get("DB_PW",#\n',
                     'tokens = List.of("a1b2",'):
            began = time.monotonic()
            vwc.redact_secrets(unit * (50000 // len(unit)))
            self.assertLess(time.monotonic() - began, 2.0, unit)

    def test_diff(self):
        fixpr = load("vorwatch-fixpr")
        for old in ('password: |\n  V!\nlib: 1\n', 'os.getenv(\n    "DB_PASSWORD",\n    "V!")\nlib: 1\n',
                    '<password>\n  V!\n</password>\nlib: 1\n'):
            old = old.replace("V!", V)
            out = "\n".join(fixpr.diff_lines({"a.yml": (old, old.replace("lib: 1", "lib: 2"))}))
            self.assertNotIn(V, out, old)
            self.assertIn("+lib: 2", out)

    def test_go_import_blocks(self):
        """an unclosed "import (" repeated down a file was read again from every one"""
        folder = tempfile.mkdtemp()
        with open(os.path.join(folder, "a.go"), "w") as f:
            f.write("package a\n" + "import (\n" * 12000)
        began = time.monotonic()
        subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-goflow"), folder], capture_output=True, timeout=60)
        self.assertLess(time.monotonic() - began, 8.0)


if __name__ == "__main__":
    unittest.main()
