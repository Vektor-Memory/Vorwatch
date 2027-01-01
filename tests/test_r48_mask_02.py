#!/usr/bin/env python3
"""Ruby's secure_compare and Node's timingSafeEqual(Buffer.from(..)) printed the value they compare with. Synthetic text only."""
import importlib.machinery
import importlib.util
import os
import sys
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
_l = importlib.machinery.SourceFileLoader("vwc_r48_02", os.path.join(BIN, "vorwatch-cloud"))
vwc = importlib.util.module_from_spec(importlib.util.spec_from_loader(_l.name, _l))
_l.exec_module(vwc)
V = "Zq7Fake" + "Val9xKp2"


class T(unittest.TestCase):
    def test_masked(self):
        for text in ('ActiveSupport::SecurityUtils.secure_compare(password, "V!")', 'Rack::Utils.secure_compare(token, "V!")', 'secure_compare("V!", params[:token])', "secure_compare(params[:password], 'V!')", 'crypto.timingSafeEqual(Buffer.from(token), Buffer.from("V!"))', 'timingSafeEqual(Buffer.from("V!"), Buffer.from(req.headers.token))', 'timingSafeEqual(Buffer.from(password, "utf8"), Buffer.from(\'V!\', "utf8"))'):
            for f in (vwc.redact_secrets, vwc.redact):
                out = f(text.replace("V!", V))
                self.assertNotIn(V, out, text)
                self.assertEqual(out.count("\n"), text.count("\n"), text)

    def test_kept(self):
        for keep in ('secure_compare(name, "abc123")', 'timingSafeEqual(Buffer.from(digest), Buffer.from("abc123"))', 'secure_compare(token, expected)'):
            self.assertEqual(vwc.redact_secrets(keep), keep)

    def test_fast(self):
        for unit in ('secure_compare(password,', 'timingSafeEqual(Buffer.from(token,', 'timingSafeEqual(Buffer.from("abc1", "utf8"),', 'secure_compare("abc1", '):
            began = time.monotonic()
            vwc.redact_secrets(unit * (50000 // len(unit)))
            self.assertLess(time.monotonic() - began, 2.0, unit)


if __name__ == "__main__":
    unittest.main()
