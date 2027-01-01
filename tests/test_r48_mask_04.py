#!/usr/bin/env python3
"""Passwords in a list were printed unless the key was password and followed by a colon. Synthetic text only."""
import importlib.machinery
import importlib.util
import os
import sys
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
_l = importlib.machinery.SourceFileLoader("vwc_r48_04", os.path.join(BIN, "vorwatch-cloud"))
vwc = importlib.util.module_from_spec(importlib.util.spec_from_loader(_l.name, _l))
_l.exec_module(vwc)
V = "Zq7Fake" + "Val9xKp2"


class T(unittest.TestCase):
    def test_masked(self):
        for text in ('password = ["V!"]', 'password=["V!"]', "token = ['V!']", 'tokens: ["V!"]', '"secrets": ["V!","V!"]', 'api_keys = ["V!"]', 'passwords = [\\n  "V!",\\n]', 'password = [ "a]b", "V!" ]', 'const apiKeys = ["x[0]", "V!"]', 'secret_key := []string{"V!"}'):
            for f in (vwc.redact_secrets, vwc.redact):
                out = f(text.replace("V!", V))
                self.assertNotIn(V, out, text)
                self.assertEqual(out.count("\n"), text.count("\n"), text)

    def test_kept(self):
        for keep in ('names = ["abc123"]', 'tokens = ["if", "else"]', 'password_fields = ["field1"]', 'secrets: [{"name": "abc123"}]'):
            self.assertEqual(vwc.redact_secrets(keep), keep)

    def test_fast(self):
        for unit in ('token = [', 'secrets: ["a1b2", ', 'a.token = []string{', 'password=["', 'token'):
            began = time.monotonic()
            vwc.redact_secrets(unit * (50000 // len(unit)))
            self.assertLess(time.monotonic() - began, 2.0, unit)


if __name__ == "__main__":
    unittest.main()
