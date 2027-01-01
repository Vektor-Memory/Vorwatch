#!/usr/bin/env python3
"""Extra-tier results past the limit per file are counted, not dropped without a word."""
import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")
loader = importlib.machinery.SourceFileLoader("jsflow", os.path.join(BIN, "vorwatch-jsflow"))
js = importlib.util.module_from_spec(importlib.util.spec_from_loader("jsflow", loader))
sys.path.insert(0, BIN)
loader.exec_module(js)


def code(n):
    return "".join("var r%d = /^(\\w+\\s?)*$/;\n" % i for i in range(n))


class Capped(unittest.TestCase):
    def test_count_of_the_rest_is_said(self):
        rows = list(js.check_file("a.js", code(js.EXTRA_PER_FILE + 3)))
        self.assertEqual([d for r, d, _ in rows if r == "capped"], ["3"])
        self.assertEqual(sum(r == "redos" for r, _, _ in rows), js.EXTRA_PER_FILE)

    def test_nothing_is_said_under_the_limit(self):
        self.assertNotIn("capped", [r for r, _, _ in js.check_file("a.js", code(js.EXTRA_PER_FILE))])

    def test_command_line_says_it_as_a_note(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.js")
            with open(p, "w") as f:
                f.write(code(js.EXTRA_PER_FILE + 3))
            out = subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-jsflow"), p], capture_output=True, text=True).stdout
        self.assertIn("3 more extra-tier result(s) not listed", out)


if __name__ == "__main__":
    unittest.main()
