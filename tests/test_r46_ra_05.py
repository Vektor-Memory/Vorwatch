"""ra-05: qb-01 made the Caddy rule look only at the request as sent ({http.request.orig_uri}), for a site whose try_files
or rewrite (before route) turns the path into /index.php. A site with 'uri strip_prefix /api' in the site block (also
before route) is the other way round: the app's route is only in {http.request.uri}, so the rule never matched there
while enforce said BLOCKING. The rule now tries both. Read only: no Caddy here."""
import importlib.machinery
import importlib.util
import os
import sys
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def module():
    loader = importlib.machinery.SourceFileLoader("vwb_r46ra05", os.path.join(BIN, "vorwatch-block"))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwb_r46ra05", loader))
    loader.exec_module(m)
    return m


def expressions(text):
    return [line.strip()[len("expression `"):-1] for line in text.splitlines() if line.strip().startswith("expression `")]


class BothAddresses(unittest.TestCase):
    def test_both(self):
        vwb = module()
        for deny in (False, True):
            text = vwb.Rule("/shop/item/{any}", ["sql"], ["GET"], ["203.0.113.5"], place="address", server="caddy").caddy(deny=deny)
            route, shapes = expressions(text)
            for u in ("orig_uri", "uri"):
                self.assertIn("{http.request.%s}.matches(r'(?i)^/" % u, route)
                self.assertIn("{http.request.%s.path}.matches(" % u, route)
                self.assertIn("{http.request.%s}.matches(" % u, shapes)
            if deny:
                self.assertTrue(route.startswith("int({time.now.unix}) < ") and route.endswith(")"), route[:80])
                self.assertEqual(route.count("("), route.count(")"))

    def test_header_rule_unchanged(self):
        vwb = module()
        text = vwb.Rule("/shop/item/{any}", ["sql"], ["GET"], [], place="header:user-agent", server="caddy").caddy()
        self.assertNotIn("{http.request.uri}.matches(r'(?i)(?", expressions(text)[1])


if __name__ == "__main__":
    unittest.main()
