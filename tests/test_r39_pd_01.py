#!/usr/bin/env python3
"""fix-pr, pnpm-lock.yaml: a package that uses the raised one is asked about at registry.npmjs.org. Its name must not go
there when an .npmrc names a private registry, or when it comes from a file, folder or git source. No network."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_fixpr_more as m

pr = m.pr


class PnpmPrivateNames(unittest.TestCase):
    def run_edit(self, files):
        calls = []

        def ask(n, v):
            calls.append((n, v))
            return m.npm(n, v) if n == "lib" else m.npm(n, v, dependencies={"lib": "^1.0.0"})
        try:
            pr.edit_pnpm(files.get, "app/pnpm-lock.yaml", "lib", "1.0.0", "1.0.1", ask)
            refused = None
        except pr.Refuse as e:
            refused = str(e)
        return calls, refused

    def test_scoped_registry_in_npmrc(self):
        lock = m.PNPM.replace("top", "@corp/top")
        for rc_path in ("app/.npmrc", ".npmrc"):
            for rc in ("@corp:registry=https://npm.corp.example/\n", "registry = https://npm.corp.example/\n"):
                calls, refused = self.run_edit({"app/pnpm-lock.yaml": lock, rc_path: rc})
                self.assertFalse([c for c in calls if c[0] == "@corp/top"], (rc_path, rc, calls))
                self.assertFalse(calls, calls)
                self.assertIn("npmrc", refused or "")

    def test_plain_npmrc_still_works(self):
        lock = m.PNPM
        calls, refused = self.run_edit({"app/pnpm-lock.yaml": lock, "app/.npmrc": "registry=https://registry.npmjs.org/\nsave-exact=true\n"})
        self.assertIsNone(refused)
        self.assertIn(("top", "2.0.0"), calls)

    def test_file_source_not_sent(self):
        lock = m.PNPM.replace("top@2.0.0", "top@file:../top").replace("version: 2.0.0", "version: file:../top")
        calls, refused = self.run_edit({"app/pnpm-lock.yaml": lock})
        self.assertFalse([c for c in calls if c[0] == "top"], calls)
        self.assertIsNotNone(refused)


if __name__ == "__main__":
    unittest.main()
