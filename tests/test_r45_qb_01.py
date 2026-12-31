"""qb-01: a Caddy rule looks at the request as sent ({http.request.orig_uri}). In a Caddyfile, rewrite, uri and try_files
run before route, so {http.request.uri} is already rewritten (a site with try_files ... /index.php) and the rule never
matched, while enforce said BLOCKING."""
import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import unittest

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def module():
    loader = importlib.machinery.SourceFileLoader("vwb_qb01", os.path.join(BIN, "vorwatch-block"))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwb_qb01", loader))
    loader.exec_module(m)
    return m


class CaddyLooksAtTheRequestAsSent(unittest.TestCase):
    def test_deny_file(self):
        sys.dont_write_bytecode = True
        vwb = module()
        for place in ("address", "user-agent"):
            text = vwb.Rule("/shop/item/{any}", ["sql"], ["GET"], ["203.0.113.5"], place=place, server="caddy").caddy(deny=True)
            self.assertNotIn("{http.request.uri}", text)
            self.assertNotIn("{http.request.uri.path}", text)
            self.assertIn("{http.request.orig_uri}.matches(", text)
            self.assertIn("{http.request.orig_uri.path}.matches(", text)

    def test_printed_rule(self):
        env = dict(os.environ, http_proxy="http://127.0.0.1:9", https_proxy="http://127.0.0.1:9")
        r = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-block"), "--route", "/shop/item/{any}", "--shape", "sql",
                            "--for", "caddy", "--allow", "203.0.113.5"], capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("{http.request.uri}", r.stdout)
        self.assertIn("{http.request.orig_uri}", r.stdout)


if __name__ == "__main__":
    unittest.main()
