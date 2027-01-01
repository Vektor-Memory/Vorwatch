"""ra-03: the 'name: value with a digit' rule looked ahead to the end of a run of characters for a digit, once at
every name, so 50 KB of 'token:' (a minified file, a log line) took 5 s or more in every output that masks
(quadratic). The look is capped at 200 characters, as in the other rules. Synthetic text only."""
import importlib.machinery
import importlib.util
import os
import sys
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load():
    loader = importlib.machinery.SourceFileLoader("vwc_r46ra03", os.path.join(BIN, "vorwatch-cloud"))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(m)
    return m


vwc = load()
V = "Zq7Fake" + "Val9xKp2"


class T(unittest.TestCase):
    def test_fast(self):
        for unit in ("token:", "password:", "secret:"):
            began = time.monotonic()
            vwc.redact_secrets(unit * (50000 // len(unit)))
            self.assertLess(time.monotonic() - began, 2.0, unit)

    def test_still_masked(self):
        for text in ("token: %s", "password is %s", "secret: 'abc-%s'"):
            self.assertNotIn(V, vwc.redact_secrets(text % V), text)


if __name__ == "__main__":
    unittest.main()
