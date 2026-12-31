#!/usr/bin/env python3
"""fix-pr, yarn.lock: a package resolved from a private registry is refused before its name goes to registry.npmjs.org.
No network."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_fixpr_more as m

pr = m.pr


class YarnPrivateRegistry(unittest.TestCase):
    def test_private_resolved_is_not_asked(self):
        calls = []
        known = m.registry()

        def ask(n, v):
            calls.append((n, v))
            return known(n, v)
        text = m.YARN.replace("https://registry.yarnpkg.com/lib", "https://npm.corp.example/lib")
        files = {"yarn.lock": text, "package.json": "{}"}
        with self.assertRaisesRegex(pr.Refuse, "public registry"):
            pr.edit_yarn(files.get, "yarn.lock", "lib", "1.0.0", "1.0.1", ask)
        self.assertEqual(calls, [])

    def test_public_still_changed(self):
        files = {"yarn.lock": m.YARN, "package.json": "{}"}
        out = pr.edit_yarn(files.get, "yarn.lock", "lib", "1.0.0", "1.0.1", m.registry())["yarn.lock"]
        self.assertIn("lib-1.0.1.tgz#" + "2" * 40, out)


if __name__ == "__main__":
    unittest.main()
