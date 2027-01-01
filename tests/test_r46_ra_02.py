"""ra-02: qa-05 masks a quoted list under password on one line ({"passwords": ["a", "x"]}), but the same list as JSON
is usually printed, one item a line, and then every item was shown. Synthetic text only."""
import importlib.machinery
import importlib.util
import os
import sys
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load():
    loader = importlib.machinery.SourceFileLoader("vwc_r46ra02", os.path.join(BIN, "vorwatch-cloud"))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(m)
    return m


vwc = load()
V = "Zq7Fake" + "Val9xKp2"


class T(unittest.TestCase):
    def test_masked(self):
        for text in ('{\n  "passwords": [\n    "a",\n    "%s"\n  ]\n}\n', 'password: ["a",\n  "%s"]\n',
                     '{"db_password": [\r\n "%s"\r\n]}', 'password: ["%s", "b"]'):
            self.assertNotIn(V, vwc.redact_secrets(text % V), repr(text))

    def test_kept(self):
        keep = '{"passwords": []}\n"versions": [\n  "v1.2.3"\n]\n'
        self.assertEqual(vwc.redact_secrets(keep), keep)

    def test_fast(self):
        for unit in ("password:[\n", "{password:[", "password:[\n\"a1\",\n", "{\"passwords\": [\n \"x9y9\"\n"):
            began = time.monotonic()
            vwc.redact_secrets(unit * (50000 // len(unit)))
            self.assertLess(time.monotonic() - began, 2.0, unit)


if __name__ == "__main__":
    unittest.main()
