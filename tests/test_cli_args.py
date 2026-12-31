#!/usr/bin/env python3
"""A mistyped option or a missing folder must be refused (exit 2), never ignored or reported as clean.
Synthetic data in a temporary home; nothing is contacted."""
import os
import subprocess
import sys
import tempfile
import shutil
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI = os.path.join(ROOT, "bin", "vorwatch")
BASH = shutil.which("bash") if os.name != "nt" else r"C:\Program Files\Git\bin\bash.exe"   # not the WSL launcher


class Arguments(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="vw cli ")
        self.addCleanup(shutil.rmtree, self.d, True)

    def run_cli(self, *args):
        env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
        env.update(HOME=self.d, VORWATCH_CONFIG=os.path.join(self.d, "none.conf"), VORWATCH_OFFLINE="true")
        return subprocess.run([BASH, CLI, *args], cwd=self.d, env=env, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=120)

    def refused(self, *args):
        r = self.run_cli(*args)
        self.assertEqual(r.returncode, 2, (args, r.stdout[-500:], r.stderr[-500:]))
        return r.stdout + r.stderr

    def test_unknown_options(self):
        for args in (("doctor", "--bogus"), ("fix-plan", "--bogus"), ("reach", "--bogus"),
                     ("history", "--bogus"), ("fix", "--bogus"), ("vex", "openvex", "--bogus")):
            self.refused(*args)

    def test_missing_folder_is_not_clean(self):
        for args in (("k8s", "files", "no such"), ("ai-scan", "no such")):
            self.assertIn("no such is not a folder", self.refused(*args))

    def test_output_that_cannot_be_written(self):
        for opt in ("--out", "--licences"):
            self.assertIn("cannot be written", self.refused("sbom", opt, os.path.join("no such", "f")))
        self.assertIn("is a folder", self.refused("html", self.d))


if __name__ == "__main__":
    sys.exit(unittest.main())
