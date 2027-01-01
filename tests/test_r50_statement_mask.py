#!/usr/bin/env python3
"""A literal anywhere in the statement after a secret name is masked, whatever its shape. Synthetic values only."""
import importlib.machinery
import importlib.util
import os
import sys
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
_l = importlib.machinery.SourceFileLoader("vwc_r50", os.path.join(BIN, "vorwatch-cloud"))
vwc = importlib.util.module_from_spec(importlib.util.spec_from_loader(_l.name, _l))
_l.exec_module(vwc)
V = "Zq7Fake" + "Val9xKp2"

LEAKS = (
    'password = os.getenv(f"X", "V!")', 'password = os.getenv(f"DB_{env}", "V!")',
    'password = [["a", ["V!"]]]', 'password = [cfg["a"], "V!"]', 'password = [\n  "V!",\n  other,',
    'const PASSWORDS: &[&str] = &["V!"];', 'password["a]b"] = "V!"', 'cfg["password]x"] = "V!"',
    'password = given or \\\n    "V!"', 'if password == \\\n    "V!":', 'password = (a\n    or "V!")',
    'const password = a ??\n  (b || "V!")',
    'password, user = "V!", "bob"', 'password.field = "V!"', 'secret_store = "V!"', 'token_secure = [a, "V!"]', 'password = a\n  ?? (\n  "V!")',
)
KEPT = (
    'password = ""', 'password = "<your-password-1>"',
    'password = "${DB_PASS_1}"', 'password_field = "field1"', 'token_url = "https://example.com/v2/token"',
    'if password:\n    x = "build42"', 'password = read(); name = "build42"', '{"password": null, "name": "build42"}',
    'The password policy was changed; see "CWE-798"', 'password = cfg["db1x"]',
)


class T(unittest.TestCase):
    def test_masked(self):
        for text in LEAKS:
            for f in (vwc.redact_secrets, vwc.redact):
                out = f(text.replace("V!", V))
                self.assertNotIn(V, out, text)
                self.assertEqual(out.count("\n"), text.count("\n"), text)

    def test_kept(self):
        for text in KEPT:
            self.assertEqual(vwc._mask_statements(text), text)

    def test_fast(self):
        for unit in ('password=[', 'password=(\n', 'password="', "password='\\", 'password = \\\n', 'password=/*',
                     'password="""', 'password=`', '"password', 'password', 'token[', 'pwd = a or ', 'secret==#'):
            text = unit * (50000 // len(unit))
            began = time.monotonic()
            vwc._mask_statements(text)
            self.assertLess(time.monotonic() - began, 2.0, unit)


if __name__ == "__main__":
    unittest.main()
