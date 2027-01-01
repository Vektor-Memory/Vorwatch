"""round 25: masking gaps (Digest response, auth tuple, bare Basic, short session cookies, Basic realm). Offline."""
import base64
import importlib.machinery
import importlib.util
import os
import time
import unittest

BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


C = load("vorwatch-cloud")
G = load("vorwatch-gcommon")
ALL = (C.redact, C.redact_secrets, G.redact)


class Masking(unittest.TestCase):
    def hidden(self, text, secret):
        for f in ALL:
            self.assertNotIn(secret, f(text), (f.__name__, text))

    def kept(self, text):
        for f in ALL:
            self.assertEqual(f(text), text, f.__name__)

    def test_digest_response(self):
        h = "0123456789abcdef" * 2
        self.hidden('Authorization: Digest username="u", nonce="n", response="%s"' % h, h)
        self.hidden('{"h": "Digest username=\\"u\\", response=\\"%s\\""}' % h, h)
        self.kept("the response=ok was slow")

    def test_auth_tuple(self):
        self.hidden("requests.get(u, auth=('alice', 'pw9'))", "pw9")
        self.hidden('requests.get(u, auth=(user, "hunter-two"))', "hunter-two")

    def test_bare_basic(self):
        v = base64.b64encode(b"u:pw1").decode()
        self.hidden("I sent Basic %s to it" % v, v)
        for text in ("basic authentication is on", "Basic Settings and basic configuration", "a basic test of data"):
            # chat only: the older 12-character rule of the other two lists does take "authentication"
            self.assertEqual(C.redact(text), text)

    def test_short_session_cookie(self):
        for name in ("sessionid", "PHPSESSID", "connect.sid", "auth_token"):
            self.hidden("Cookie: theme=dark; %s=q7Z" % name, "q7Z")
        self.kept("Cookie: theme=dark; lang=en")

    def test_basic_realm(self):
        self.kept("Authorization: Basic realm")
        self.hidden("Authorization: Basic YTpi", "YTpi")
        self.hidden("Authorization: Basic realmXY12", "realmXY12")

    def test_long_inputs(self):
        for unit in ("Digest ", "Digest response=", "auth=(", "auth=('a', '", "Basic ", "Basic QUFB", "Cookie: sid=",
                     "Cookie: " + "sess" * 500, "authorization: basic realm "):
            text = (unit * (80000 // len(unit) + 1))[:80000]
            for f in ALL:
                start = time.time()
                f(text)
                self.assertLess(time.time() - start, 1, (f.__name__, unit[:20]))


if __name__ == "__main__":
    unittest.main()
