#!/usr/bin/env python3
"""A space inside a subscript ( config[ "password" ] ) left the value in clear. Synthetic text only."""
import importlib.machinery
import importlib.util
import os
import sys
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
_l = importlib.machinery.SourceFileLoader("vwc_r48_03", os.path.join(BIN, "vorwatch-cloud"))
vwc = importlib.util.module_from_spec(importlib.util.spec_from_loader(_l.name, _l))
_l.exec_module(vwc)
V = "Zq7Fake" + "Val9xKp2"


class T(unittest.TestCase):
    def test_masked(self):
        for text in ('config[ "password" ] = "V!"', "cfg[ 'db' ][ 'password' ] = 'V!'", 'config["password" ]="V!"', 'os.environ[ "DB_PASS" ] = "V!"', 'if headers[ "token" ] == "V!":', "strcmp($_POST[ 'password' ], 'V!')", 'config[ "password" ][ 0 ] = "V!"'):
            for f in (vwc.redact_secrets, vwc.redact):
                out = f(text.replace("V!", V))
                self.assertNotIn(V, out, text)
                self.assertEqual(out.count("\n"), text.count("\n"), text)

    def test_kept(self):
        for keep in ('config[ "name" ] = "abc123"', 'if headers[ "host" ] == "abc123":'):
            self.assertEqual(vwc.redact_secrets(keep), keep)

    def test_fast(self):
        for unit in ('password" ]', 'password[ "a" ] ', 'token" ] == ', "strcmp(a[ 'token' ] "):
            began = time.monotonic()
            vwc.redact_secrets(unit * (50000 // len(unit)))
            self.assertLess(time.monotonic() - began, 2.0, unit)


if __name__ == "__main__":
    unittest.main()
