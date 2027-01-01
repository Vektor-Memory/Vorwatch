#!/usr/bin/env python3
"""`vorwatch ci --setup` copies the data files the helpers read, not only the programs."""
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class CiSetupData(unittest.TestCase):
    def test_data_files_go_with_the_helpers(self):
        data = sorted(n for n in os.listdir(os.path.join(ROOT, "bin")) if n.endswith(".json"))
        self.assertIn("vorwatch-jsspecs.json", data)
        for host in ("github", "gitlab"):
            with tempfile.TemporaryDirectory() as d:
                r = subprocess.run([sys.executable, "-B", os.path.join(ROOT, "bin", "vorwatch-ci"), "--setup", host, d],
                                   capture_output=True, text=True, timeout=120)
                self.assertEqual(r.returncode, 0, r.stderr)
                got = os.listdir(os.path.join(d, ".vorwatch", "bin"))
                self.assertEqual([n for n in data if n not in got], [])


if __name__ == "__main__":
    unittest.main()
