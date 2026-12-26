"""python tests/test_starter_rules.py - the shipped rules: each finds its bad sample and leaves its good one."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
TOOL = os.path.join(ROOT, "bin", "vorwatch-coderules")
LIBRARY = os.path.join(ROOT, "rules", "starter.json")
ENDS = {"py": ".py", "js": ".js", "go": ".go", "php": ".php", "ruby": ".rb", "java": ".java", "cs": ".cs", "c": ".c"}


def run(*args):
    return subprocess.run([sys.executable, TOOL, "rules"] + list(args), capture_output=True, text=True, timeout=120)


class Starter(unittest.TestCase):
    def setUp(self):
        with open(LIBRARY, encoding="utf-8") as f:
            self.rules = json.load(f)["rules"]

    def test_every_rule_has_both_samples(self):
        for r in self.rules:
            self.assertTrue(r["tests"].get("match") and r["tests"].get("clean"), r["id"])
        done = run("test", LIBRARY)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_run_over_files(self):
        with tempfile.TemporaryDirectory() as d:
            for r in self.rules:
                for kind in ("match", "clean"):
                    for n, code in enumerate(r["tests"][kind]):
                        with open(os.path.join(d, "%s_%s%d%s" % (r["id"], kind, n, ENDS[r["languages"][0]])), "w") as f:
                            f.write(code + "\n")
            done = run("run", LIBRARY, d)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        for r in self.rules:
            tag = "[rule %s]" % r["id"]
            found = [line for line in done.stdout.splitlines() if tag in line]
            self.assertEqual(len(found), len(r["tests"]["match"]), (r["id"], found))
            self.assertTrue(all("%s_match" % r["id"] in line for line in found), found)


if __name__ == "__main__":
    unittest.main()
