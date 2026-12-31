"""password['x'] = value rule: an unbounded run of [..] subscripts let each 'password' walk to the end of a line of
'[password[x]', 50 KB took 4 s (quadratic). Synthetic text only."""
import importlib.machinery
import importlib.util
import os
import sys
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load():
    loader = importlib.machinery.SourceFileLoader("vwc_r45qa", os.path.join(BIN, "vorwatch-cloud"))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(m)
    return m


vwc = load()
V = "Zq7Fake" + "Val9xKp2"


class T(unittest.TestCase):
    def test_linear(self):
        began = time.monotonic()
        vwc.redact_secrets("[password[x]" * 4200)
        self.assertLess(time.monotonic() - began, 2.0)

    def test_still_masked(self):
        for text in ("password['db'] = '%s'", "config[\"secret\"][\"a\"][\"b\"] => \"%s\"", "$password['x'] = %s;"):
            self.assertNotIn(V, vwc.redact_secrets(text % V), text)


if __name__ == "__main__":
    unittest.main()
