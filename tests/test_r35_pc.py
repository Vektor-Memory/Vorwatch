#!/usr/bin/env python3
"""r35 pc: the printed Apache httpd rule. mod_rewrite reads a CondPattern that starts with =, <, >, ! or -x as a string
or file test, not as a regex, so such a pattern never matched and the rule did not catch what it said. No network."""
import importlib.machinery
import importlib.util
import os
import re
import sys
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, path)
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(module)
    return module


vwb = load("vwb_r35pc", os.path.join(ROOT, "bin", "vorwatch-block"))
# what mod_rewrite takes as something other than a regex at the start of a CondPattern (after an optional !)
NOT_A_REGEX = re.compile(r"^!|^(?:<=?|>=?|=|-(?:d|f|F|h|l|L|s|U|x|eq|ge|gt|le|lt|ne|ipmatch|strmatch|strcmatch|fnmatch)\b)")


def conds(text):
    return [l.split(" ") for l in text.splitlines() if l.startswith("RewriteCond %{") and "%{TIME}" not in l]


class ApacheCondPatterns(unittest.TestCase):
    def test_every_pattern_is_read_as_a_regex(self):
        for place in ("address", "user-agent", "referer", "header:X-Api-Key"):
            for shape in vwb.SHAPES:
                r = vwb.Rule("/shop/item/{any}", [shape], ["GET"], allow=["203.0.113.7"], place=place)
                for parts in conds(r.apache()):
                    self.assertFalse(NOT_A_REGEX.search(parts[2]), (place, shape, " ".join(parts)[:120]))

    def test_a_redirect_on_the_address_still_fits(self):
        r = vwb.Rule("/shop/item/{any}", ["redirect"], ["GET"], allow=["203.0.113.7"])
        line = "GET /shop/item/1?next=//evil.example/ HTTP/1.1"
        pats = [p[2] for p in conds(r.apache())][2:]
        self.assertTrue(pats)
        self.assertTrue(any(re.search("(?i)" + p.replace(r"\x23", "#"), line) for p in pats))
        self.assertFalse(any(re.search("(?i)" + p, "GET /shop/item/1?next=/home HTTP/1.1") for p in pats))


if __name__ == "__main__":
    unittest.main()
