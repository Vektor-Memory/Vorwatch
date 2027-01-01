"""257cc01 masks a fallback beside a secret name, but not a default given by keyword (configparser fallback=) or in a
Ruby block (ENV.fetch('X') { 'v' }): the value was printed. Synthetic text only."""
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
        for text in ("password = cfg.get('db', 'password', fallback='%s')", "password = ENV.fetch('DB_PASSWORD') { '%s' }",
                     "token = ENV.fetch(\"API_TOKEN\") do \"%s\" end", "s = settings.value('secret_key', default='%s')"):
            self.assertNotIn(V, vwc.redact_secrets(text % V), text)

    def test_kept(self):
        keep = "host = cfg.get('db', 'host', fallback='db1.local')"
        self.assertEqual(vwc.redact_secrets(keep), keep)


if __name__ == "__main__":
    unittest.main()
