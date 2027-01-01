#!/usr/bin/env python3
"""fix-pr, pnpm-lock.yaml: a package that uses the raised one is asked about at registry.npmjs.org. Its name must not go
there when the lockfile shows it came from another registry (a tarball address), or when the registry is set outside the
repository (~/.npmrc, NPM_CONFIG_REGISTRY, npm_config_@scope:registry). No network."""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_fixpr_more as m

pr = m.pr
LOCK = m.PNPM.replace("top", "@corp/top")


class PnpmRegistryOutsideRepo(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="vw-qd01-")
        clean = {k: v for k, v in os.environ.items() if not k.lower().startswith("npm_config_")}
        clean.update(HOME=self.home, USERPROFILE=self.home, XDG_CONFIG_HOME=os.path.join(self.home, ".config"))
        self.env = mock.patch.dict(os.environ, clean, clear=True)
        self.env.start()

    def tearDown(self):
        self.env.stop()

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

    def private(self, calls):
        return [c for c in calls if c[0] == "@corp/top"]

    def test_tarball_from_another_registry(self):
        lock = LOCK.replace("  '@corp/top@2.0.0':\n    resolution: {integrity: %s}" % m.OLD_SUM,
                            "  '@corp/top@2.0.0':\n    resolution: {integrity: %s, tarball: https://npm.corp.example/@corp/top/-/top-2.0.0.tgz}" % m.OLD_SUM)
        lock = lock.replace("  @corp/top@2.0.0:\n    resolution: {integrity: %s}" % m.OLD_SUM,
                            "  '@corp/top@2.0.0':\n    resolution: {integrity: %s, tarball: https://npm.corp.example/@corp/top/-/top-2.0.0.tgz}" % m.OLD_SUM)
        self.assertIn("tarball", lock)
        calls, refused = self.run_edit({"app/pnpm-lock.yaml": lock})
        self.assertFalse(self.private(calls), calls)
        self.assertIsNotNone(refused)

    def test_home_npmrc(self):
        with open(os.path.join(self.home, ".npmrc"), "w") as f:
            f.write("@corp:registry=https://npm.corp.example/\n")
        calls, refused = self.run_edit({"app/pnpm-lock.yaml": LOCK})
        self.assertFalse(self.private(calls), calls)
        self.assertIsNotNone(refused)

    def test_env_registry(self):
        for key in ("NPM_CONFIG_REGISTRY", "npm_config_registry", "npm_config_@corp:registry"):
            with mock.patch.dict(os.environ, {key: "https://npm.corp.example/"}):
                calls, refused = self.run_edit({"app/pnpm-lock.yaml": LOCK})
            self.assertFalse(self.private(calls), (key, calls))
            self.assertIsNotNone(refused, key)

    def test_public_still_works(self):
        with open(os.path.join(self.home, ".npmrc"), "w") as f:
            f.write("registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken=x\n")
        calls, refused = self.run_edit({"app/pnpm-lock.yaml": m.PNPM})
        self.assertIsNone(refused)
        self.assertIn(("top", "2.0.0"), calls)


if __name__ == "__main__":
    unittest.main()
