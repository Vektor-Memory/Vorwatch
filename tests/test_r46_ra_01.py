"""ra-01: qa-03 masks strcmp(password, "x") and hash_equals($secret, 'x'), but not the same calls with the name in a
quoted subscript (strcmp($_POST['password'], 'x'), compare_digest(headers["token"], "x")) or with the literal first
(hash_equals('x', $secret), PHP's own order). The value was printed. Synthetic text only."""
import importlib.machinery
import importlib.util
import os
import sys
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load():
    loader = importlib.machinery.SourceFileLoader("vwc_r46ra01", os.path.join(BIN, "vorwatch-cloud"))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(m)
    return m


vwc = load()
V = "Zq7Fake" + "Val9xKp2"


class T(unittest.TestCase):
    def test_masked(self):
        for text in ("if (strcmp($_POST['password'], '%s') == 0)", 'hmac.compare_digest(request.headers["token"], "%s")',
                     "if (hash_equals('%s', $secret))", 'secrets.compare_digest("%s", password)',
                     'hmac.compare_digest(password.encode(), b"%s")'):
            self.assertNotIn(V, vwc.redact_secrets(text % V), text)

    def test_kept(self):
        for keep in ('if (strcmp($_POST["name"], "abc123") == 0)', "hash_equals('abc123', $user)", 'strcmp("password1", "x")'):
            self.assertEqual(vwc.redact_secrets(keep), keep)

    def test_fast(self):
        for unit in ("strcmp($_POST['password'", "hash_equals('a1b2", "compare_digest(\"x1x1x1\", ", "strcmp(a,password"):
            began = time.monotonic()
            vwc.redact_secrets(unit * (50000 // len(unit)))
            self.assertLess(time.monotonic() - began, 2.0, unit)


if __name__ == "__main__":
    unittest.main()
