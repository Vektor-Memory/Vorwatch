"""257cc01 masks a literal compared with a secret name, but only as 'password == "x"'. The same check written
'"x" == password', password.equals("x") or strcmp(password, "x") still printed the value. Synthetic text only."""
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
        for text in ('if "%s" == password:', "if ('%s' === token) {", 'return password.equals("%s");',
                     'if (strcmp(password, "%s") == 0)', "if (hash_equals($secret, '%s'))", 'if "%s".equals(apiKey)'):
            self.assertNotIn(V, vwc.redact_secrets(text % V), text)

    def test_kept(self):
        for keep in ('if "GET" == method:', 'if (strcmp(name, "abc123") == 0)', 'x.equals("v1.2.3")'):
            self.assertEqual(vwc.redact_secrets(keep), keep)


if __name__ == "__main__":
    unittest.main()
