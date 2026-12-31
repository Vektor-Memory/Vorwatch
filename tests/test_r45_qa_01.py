"""YAML list masking (58c03fd): every '- password:' line read all later list items again, so a 50 KB file of such
lines took 6 s in every output that masks. Synthetic text only."""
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
        vwc.redact_secrets("password:\n- " * 4200)
        self.assertLess(time.monotonic() - began, 2.0)

    def test_still_masked(self):
        for text in ("password:\n  - %s\n", "db_password:\n- %s\n- other\n", "password:\n  - a1b2c3\n  - password:\n      - %s\n"):
            self.assertNotIn(V, vwc.redact_secrets(text % V), text)
        self.assertIn("- required", vwc.redact_secrets("password:\n  - required\n"))


if __name__ == "__main__":
    unittest.main()
