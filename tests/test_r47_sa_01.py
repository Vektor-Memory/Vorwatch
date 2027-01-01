"""sa-01: ra-01 masks compare_digest(password.encode(), b"x"), but the same call with an argument to the method, as
Python code usually writes it (password.encode("utf-8")), still printed the value. Synthetic text only."""
import importlib.machinery
import importlib.util
import os
import sys
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load():
    loader = importlib.machinery.SourceFileLoader("vwc_r47sa01", os.path.join(BIN, "vorwatch-cloud"))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(m)
    return m


vwc = load()
V = "Zq7Fake" + "Val9xKp2"


class T(unittest.TestCase):
    def test_masked(self):
        for text in ('hmac.compare_digest(password.encode("utf-8"), b"%s")', "hmac.compare_digest(token.encode('utf-8'), b'%s')",
                     'compare_digest(request.form["password"].encode("utf-8"), b"%s")', 'compare_digest(password.encode(), b"%s")'):
            self.assertNotIn(V, vwc.redact_secrets(text % V), text)

    def test_kept(self):
        for keep in ('compare_digest(name.encode("utf-8"), b"abc123")', 'compare_digest(password.encode("utf-8"), b"")'):
            self.assertEqual(vwc.redact_secrets(keep), keep)

    def test_fast(self):
        for unit in ('compare_digest(password.encode("', 'strcmp(token.x("a1"),', 'compare_digest(password.encode("utf-8")'):
            began = time.monotonic()
            vwc.redact_secrets(unit * (50000 // len(unit)))
            self.assertLess(time.monotonic() - began, 2.0, unit)


if __name__ == "__main__":
    unittest.main()
