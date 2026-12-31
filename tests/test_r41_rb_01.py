#!/usr/bin/env python3
"""Round 41 rb-01: a fleet report whose time is past 64 bits must not reach .seen, which the dashboard
(serde_json, 64-bit times) then could not read at all, losing replay and report-gone notes for every server.
Synthetic data; nothing is contacted."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VIEW = os.path.join(ROOT, "bin", "vorwatch-fleetview")


def strict_int(s):
    v = int(s)
    if not -2 ** 63 <= v < 2 ** 63:
        raise ValueError("number out of range for the dashboard")
    return v


class Seen(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_FLEET")}

    def report(self, name, stamp):
        body = {"format": 1, "server": name, "time": stamp, "sources": {}}
        with open(os.path.join(self.d, name + ".json"), "w", encoding="utf-8") as f:
            json.dump({"body": body}, f)

    def view(self):
        return subprocess.run([sys.executable, "-I", VIEW, "view", self.d, "--json"], env=self.env, capture_output=True, text=True, timeout=60)

    def test_huge_time_does_not_poison_seen(self):
        self.report("good", int(time.time()))
        self.report("evil", 10 ** 400)
        self.view()
        with open(os.path.join(self.d, ".seen"), encoding="utf-8") as f:
            seen = json.load(f, parse_int=strict_int)
        self.assertIn("good", seen)
        rows = {r["server"]: r for r in json.loads(self.view().stdout)}
        self.assertTrue(rows["evil"]["problem"], rows["evil"])

    def test_poisoned_seen_is_cleaned(self):
        self.report("good", int(time.time()))
        with open(os.path.join(self.d, ".seen"), "w", encoding="utf-8") as f:
            f.write('{"good": 5, "old": %s}' % ("9" * 400))
        self.view()
        with open(os.path.join(self.d, ".seen"), encoding="utf-8") as f:
            seen = json.load(f, parse_int=strict_int)
        self.assertEqual(set(seen), {"good"})


if __name__ == "__main__":
    unittest.main()
