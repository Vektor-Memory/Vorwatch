"""58c03fd: a quoted YAML or JSON list on one line under password ('password: ["x", "y"]') and Markdown bold with a
word before the name ('**DB password**: x') still printed the value. Synthetic text only."""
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
    def test_masked(self):
        for text in ('password: ["%s", "b"]', '{"passwords": ["a", "%s"]}', "  db_password: ['%s']",
                     "**DB password**: %s", "__Admin password__ = %s"):
            self.assertNotIn(V, vwc.redact_secrets(text % V), text)

    def test_kept(self):
        for keep in ('hosts: ["db1", "db2"]', "**Reset password**: see the guide"):
            self.assertEqual(vwc.redact_secrets(keep), keep)


if __name__ == "__main__":
    unittest.main()
