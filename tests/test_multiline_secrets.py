#!/usr/bin/env python3
"""a quoted secret written over several lines is masked by every redactor. Fakes are joined at run time."""
import importlib.machinery
import importlib.util
import os
import sys
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_ml", os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


cloud = load("vorwatch-cloud")
FIRST, SECOND = "Zq7v" + "Lm2pTr9x", "Wb4n" + "Hc8sKd3f"
NAME = "pass" + "word"
CASES = [NAME + " = " + q + first + "\n" + SECOND + q + "\nafter = 1"
         for q in ('"', "'", "`", '"' * 3, "'" * 3) for first in (FIRST, "", "a ")]
CASES += [NAME + ': "\n  ' + SECOND + '"', '{"' + NAME + '": "' + FIRST + "\n" + SECOND + '"}',
          "api_" + "key =\n  '" + FIRST + "\n" + SECOND + "'", NAME + ' = "' + FIRST + "\n" + SECOND]


class Multiline(unittest.TestCase):
    def check(self, redact):
        for text in CASES:
            out = redact(text)
            self.assertNotIn(FIRST, out, repr(text))
            self.assertNotIn(SECOND, out, repr(text))

    def test_cloud(self):
        self.check(cloud.redact_secrets)
        self.check(cloud.redact)

    def test_gcommon_and_users(self):
        self.check(load("vorwatch-gcommon").redact)
        self.check(load("vorwatch-triage").scrub)
        self.check(load("vorwatch-tracee").scrub)

    def test_mcp(self):
        mcp = load("vorwatch-mcp")
        self.check(mcp.redact)
        self.check(mcp.clean)

    def test_notify(self):
        self.check(load("vorwatch-notify-chat").clean)
        self.check(load("vorwatch-notify-more").clean)

    def test_code_sent_to_a_model(self):
        ai = load("vorwatch-aiscan")
        for path, text in (("a.js", "const " + NAME + " = `" + FIRST + "\n" + SECOND + "`;\n"),
                           ("a.py", NAME + " = " + '"' * 3 + FIRST + "\n" + SECOND + '"' * 3 + "\n")):
            out = ai.redact_code(path, text)
            self.assertNotIn(FIRST, out)
            self.assertNotIn(SECOND, out)

    def test_far_into_a_long_text(self):
        out = cloud.redact_secrets("line\n" * 2000 + CASES[0] + "\n" + NAME + ' = "' + "x" * 5000 + "\n" + SECOND + '"')
        self.assertNotIn(FIRST, out)
        self.assertNotIn(SECOND, out)

    def test_line_count_and_neighbours_stay(self):
        out = cloud.redact_secrets(CASES[0])
        self.assertEqual(out.count("\n"), CASES[0].count("\n"))
        self.assertIn("after = 1", out)
        self.assertEqual(cloud.redact_secrets("secrets: file\nnext line"), "secrets: file\nnext line")


if __name__ == "__main__":
    unittest.main()
