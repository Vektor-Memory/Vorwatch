#!/usr/bin/env python3
"""Round 48: a check that failed on a server is said in its fleet report, not shown as nothing found."""
import os
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-fleetview")


def run(args, data):
    env = dict(os.environ, VORWATCH_DIR=data)
    env.pop("VORWATCH_FLEET_KEY_FILE", None)
    return subprocess.run([sys.executable, TOOL] + args, env=env, capture_output=True, text=True)


def write(folder, name, text):
    with open(os.path.join(folder, name), "w", encoding="utf-8") as f:
        f.write(text)


class FailedChecks(unittest.TestCase):
    def test_error_state_travels_with_the_report(self):
        with tempfile.TemporaryDirectory() as d:
            data, out = os.path.join(d, "data"), os.path.join(d, "fleet")
            os.mkdir(data)
            write(data, "app-findings.txt", "")
            write(data, "software-findings.txt", "")
            write(data, "app-error-state.txt", "code: the check crashed\n")
            write(data, "software-error-state.txt", "could not reach endoflife.date\n")
            write(data, "libs-error-state.txt", "offline mode is on, so libraries were not checked\n")
            self.assertEqual(run(["export", os.path.join(out, "web1.json"), "--name", "web1"], data).returncode, 0)
            said = run(["view", out], data).stdout
            for words in ("the check crashed", "could not reach endoflife.date", "libraries were not checked"):
                self.assertIn(words, said)


if __name__ == "__main__":
    unittest.main()
