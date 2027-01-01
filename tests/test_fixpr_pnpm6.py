#!/usr/bin/env python3
"""vorwatch-fixpr: pnpm lockfile 6 (pnpm 8), and what a refusal by a code host is said to mean. No network."""
import os
import sys
import unittest
import urllib.error

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_fixpr import pr
from test_fixpr_more import OLD_SUM, NEW_SUM, npm, registry, change

ONE = """lockfileVersion: '6.0'

dependencies:
  lib:
    specifier: ^1.0.0
    version: 1.0.0
  top:
    specifier: ^2.0.0
    version: 2.0.0

packages:

  /lib@1.0.0:
    resolution: {integrity: %s}
    deprecated: old
    dev: false

  /top@2.0.0:
    resolution: {integrity: %s}
    dependencies:
      lib: 1.0.0
    peerDependencies:
      lib: 1.0.0
    dev: false
""" % (OLD_SUM, OLD_SUM)
MANY = ONE.replace("\ndependencies:\n  lib:", "\nimporters:\n\n  .:\n    dependencies:\n      lib:", 1).replace(
    "    specifier: ^1.0.0\n    version: 1.0.0\n  top:\n    specifier: ^2.0.0\n    version: 2.0.0\n",
    "        specifier: ^1.0.0\n        version: 1.0.0\n      top:\n        specifier: ^2.0.0\n        version: 2.0.0\n")


def ask(wanted="^1.0.0"):
    top = registry({("top", "2.0.0"): npm("top", "2.0.0", dependencies={"lib": wanted})})
    return lambda n, v: npm(n, v) if n == "lib" else top(n, v)


class Pnpm6(unittest.TestCase):
    def test_one_project_and_workspace(self):
        for text in (ONE, MANY):
            got = change(pr.edit_pnpm, {"pnpm-lock.yaml": text}, "pnpm-lock.yaml", "lib", "npm", ask=ask())["pnpm-lock.yaml"]
            want = text.replace("/lib@1.0.0:", "/lib@1.0.1:").replace("    deprecated: old\n", "")
            want = want.replace("integrity: %s}\n    dev" % OLD_SUM, "integrity: %s}\n    dev" % NEW_SUM, 1)
            # the dependency of top changes, its peer range does not
            want = want.replace("    dependencies:\n      lib: 1.0.0\n    peer", "    dependencies:\n      lib: 1.0.1\n    peer")
            want = want.replace("^1.0.0\n%sversion: 1.0.0" % (" " * (4 if text is ONE else 8)),
                                "^1.0.0\n%sversion: 1.0.1" % (" " * (4 if text is ONE else 8)))
            self.assertEqual(got, want)
            self.assertTrue(pr.only_this("pnpm-lock.yaml", text, got, "lib", "1.0.0", "1.0.1"), got)

    def test_refusals(self):
        for text, wanted, why in ((ONE, "1.0.0", "held back by top"),
                                  (ONE.replace("specifier: ^1.0.0", "specifier: 1.0.0"), "^1.0.0", "does not fit"),
                                  (ONE.replace("      lib: 1.0.0\n    peer", "      alias: /lib@1.0.0\n    peer"), "^1.0.0", "another name"),
                                  (ONE.replace("'6.0'", "'5.4'"), "^1.0.0", "version 9 and 6")):
            with self.assertRaisesRegex(pr.Refuse, why):
                pr.edit_pnpm({"pnpm-lock.yaml": text}.get, "pnpm-lock.yaml", "lib", "1.0.0", "1.0.1", ask(wanted))


class Refused(unittest.TestCase):
    def test_the_answer_is_explained(self):
        def say(code, host="github"):
            return pr.why_refused(urllib.error.HTTPError("https://x/secret", code, "m", {}, None), host)
        self.assertIn("Contents and Pull requests: write", say(403))
        self.assertIn("Contents and Pull requests: write", say(404))
        self.assertIn("branch rule", say(422))
        self.assertIn("repository write", say(403, "bitbucket"))
        self.assertIn("branch rule", say(403, "gitea"))
        self.assertEqual(say(500), "HTTP 500")
        self.assertNotIn("secret", say(401))


if __name__ == "__main__":
    unittest.main()
