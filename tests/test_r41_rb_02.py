#!/usr/bin/env python3
"""Round 41 rb-02: an app finding is redacted before it is cut into tab fields, so that "password: value"
split across where and what is still masked in the fleet report. Synthetic data; nothing is contacted."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VIEW = os.path.join(ROOT, "bin", "vorwatch-fleetview")
SECRETS = ("hunter2hunter2", "Sup3rS3cretValue", "9f8e7d6c5b4a39281706f5e4d3c2b1a0")


class Redact(unittest.TestCase):
    def test_split_key_value_is_redacted(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "app-findings.txt"), "w", encoding="utf-8") as f:
            f.write("HIGH APP-WATCH: secrets - password: hunter2hunter2\n"
                    "HIGH APP-WATCH: secrets - /srv/a.env:3 - DB_PASSWORD: Sup3rS3cretValue!\n"
                    "HIGH APP-WATCH: secrets - api_key: 9f8e7d6c5b4a39281706f5e4d3c2b1a0\n")
        env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_FLEET")}
        env["VORWATCH_DIR"] = d
        r = subprocess.run([sys.executable, "-I", VIEW, "export", "-", "--name", "web1"], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("APP", r.stdout.upper())
        for s in SECRETS:
            self.assertNotIn(s, r.stdout)


if __name__ == "__main__":
    unittest.main()
