#!/usr/bin/env python3
"""A default given to a call was printed when the call ran over lines, and for a name such as DB_PASS. Synthetic text only."""
import importlib.machinery
import importlib.util
import os
import sys
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
_l = importlib.machinery.SourceFileLoader("vwc_r48_01", os.path.join(BIN, "vorwatch-cloud"))
vwc = importlib.util.module_from_spec(importlib.util.spec_from_loader(_l.name, _l))
_l.exec_module(vwc)
V = "Zq7Fake" + "Val9xKp2"


class T(unittest.TestCase):
    def test_masked(self):
        for text in ('os.getenv(\n    "DB_PASS",\n    "V!")', 'os.getenv(\n    "DB_PASSWORD",\n    "V!",\n)', 'os.environ.get("API_TOKEN",\n "V!")', 'os.getenv("DB_PASS", "V!")', 'password = (\n    "V!"\n)', 'password = os.getenv("X") or (\n "V!")'):
            for f in (vwc.redact_secrets, vwc.redact):
                out = f(text.replace("V!", V))
                self.assertNotIn(V, out, text)
                self.assertEqual(out.count("\n"), text.count("\n"), text)

    def test_kept(self):
        for keep in ('headers.get("token", "")', 'os.getenv(\n    "DB_PASS",\n    "")', 'cfg.get("compass", "north1")', 'os.getenv(\n    "HOME",\n    "abc123")'):
            self.assertEqual(vwc.redact_secrets(keep), keep)

    def test_fast(self):
        for unit in ('get(\n "DB_PASS",', 'get(\n\n\n\n', 'password = (\n', 'password = x or ', '("pwd",'):
            began = time.monotonic()
            vwc.redact_secrets(unit * (50000 // len(unit)))
            self.assertLess(time.monotonic() - began, 2.0, unit)


if __name__ == "__main__":
    unittest.main()
