"""ra-04: qa-04 masks a default in a Ruby block, ENV.fetch('DB_PASSWORD') { 'x' } and do 'x' end, but only on one line.
A do ... end block is usually written over lines, and then the value was printed. Synthetic text only."""
import importlib.machinery
import importlib.util
import os
import sys
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load():
    loader = importlib.machinery.SourceFileLoader("vwc_r46ra04", os.path.join(BIN, "vorwatch-cloud"))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(m)
    return m


vwc = load()
V = "Zq7Fake" + "Val9xKp2"


class T(unittest.TestCase):
    def test_masked(self):
        for text in ("password = ENV.fetch('DB_PASSWORD') do\n  '%s'\nend\n", "token = ENV.fetch(\"API_TOKEN\") {\n  \"%s\"\n}\n",
                     "ENV.fetch('SECRET_KEY') do |name|\r\n    '%s'\r\nend"):
            self.assertNotIn(V, vwc.redact_secrets(text % V), repr(text))

    def test_fast(self):
        unit = "fetch('password') do\n"
        began = time.monotonic()
        vwc.redact_secrets(unit * (50000 // len(unit)))
        self.assertLess(time.monotonic() - began, 2.0)


if __name__ == "__main__":
    unittest.main()
