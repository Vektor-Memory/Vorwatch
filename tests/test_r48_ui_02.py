#!/usr/bin/env python3
"""Round 48: a report from a server that was never scanned is not listed as a server with 0 findings."""
import os
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-fleetview")


class NeverScanned(unittest.TestCase):
    def test_no_results_is_a_problem(self):
        with tempfile.TemporaryDirectory() as d:
            data, out = os.path.join(d, "data"), os.path.join(d, "fleet")
            os.mkdir(data)
            env = dict(os.environ, VORWATCH_DIR=data)
            env.pop("VORWATCH_FLEET_KEY_FILE", None)

            def run(*args):
                return subprocess.run([sys.executable, TOOL] + list(args), env=env, capture_output=True, text=True)

            self.assertEqual(run("export", os.path.join(out, "new1.json"), "--name", "new1").returncode, 0)
            r = run("view", out)
            self.assertIn("nothing was checked", r.stdout)
            self.assertNotIn("0 finding(s)", r.stdout)
            self.assertEqual(r.returncode, 1)


if __name__ == "__main__":
    unittest.main()
