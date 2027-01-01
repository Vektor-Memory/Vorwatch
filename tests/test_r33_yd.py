#!/usr/bin/env python3
"""round 33, part yd: vorwatch-fixpr reads pnpm-lock.yaml again as a whole; a value with a comment, anchor, alias or tag
behind it is refused, so a version the line edits miss is never written next to a changed package. Stand-ins only, no network."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_fixpr_more as more
from test_fixpr_more import pr

ASK = staticmethod(lambda n, v: more.npm(n, v) if n == "lib" else more.registry(
    {("top", "2.0.0"): more.npm("top", "2.0.0", dependencies={"lib": "^1.0.0"})})(n, v))


class PnpmComments(unittest.TestCase):
    ask = ASK

    def test_a_version_behind_a_comment_is_not_left_old(self):
        for a, b in (("        version: 1.0.0", "        version: 1.0.0 # pinned"),
                     ("      lib: 1.0.0", "      lib: 1.0.0 # pinned"),
                     ("      lib: 1.0.0", "      lib: 1.0.0\t# pinned"),
                     ("        version: 1.0.0", "        version: !!str 1.0.0")):
            text = more.PNPM.replace(a, b)
            with self.assertRaisesRegex(pr.Refuse, "as a whole"):
                pr.edit_pnpm({"pnpm-lock.yaml": text}.get, "pnpm-lock.yaml", "lib", "1.0.0", "1.0.1", self.ask)
            self.assertFalse(pr.only_this("pnpm-lock.yaml", more.PNPM, text, "lib", "1.0.0", "1.0.1"))

    def test_values_pnpm_writes_still_read(self):
        text = more.PNPM.replace("specifier: 2.0.0", "specifier: github:o/top#abc123")
        self.assertEqual(pr._yaml(text)["importers"]["."]["dependencies"]["top"]["specifier"], "github:o/top#abc123")
        self.assertEqual(pr._yaml("a: 'x # y'\nb: \"*z\"\n"), {"a": "x # y", "b": "*z"})
        out = more.change(pr.edit_pnpm, {"pnpm-lock.yaml": more.PNPM}, "pnpm-lock.yaml", "lib", "npm", ask=self.ask)["pnpm-lock.yaml"]
        self.assertTrue(pr.only_this("pnpm-lock.yaml", more.PNPM, out, "lib", "1.0.0", "1.0.1"))


if __name__ == "__main__":
    unittest.main()
