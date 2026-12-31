#!/usr/bin/env python3
"""Saves of the decisions file made at once must all be kept, and a lock file left behind must stop nobody.
The dashboard's side of the same lock is tested in ui/src/triage.rs."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TRIAGE = os.path.join(ROOT, "bin", "vorwatch-triage")
# holds the lock until it is killed or its input closes
HOLD = """import importlib.machinery, sys
t = importlib.machinery.SourceFileLoader("t", sys.argv[1]).load_module()
with t.locked(sys.argv[2]):
    print("held", flush=True)
    sys.stdin.read()
"""


class Lock(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="vw lock ")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.f = os.path.join(self.d, "decisions.json")

    def decide(self, n):
        return subprocess.Popen([sys.executable, TRIAGE, "decide", "CVE-2026-%04d" % n, "npm:a", "false_positive",
                                 "--detail", "why", "--decisions", self.f], env=dict(os.environ, VORWATCH_DIR=self.d),
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    def finish(self, p):
        err = p.communicate(timeout=120)[1]
        self.assertEqual(p.returncode, 0, err)

    def holder(self):
        p = subprocess.Popen([sys.executable, "-B", "-c", HOLD, TRIAGE, self.f], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, text=True)
        self.addCleanup(p.communicate)
        self.addCleanup(p.kill)
        self.assertEqual(p.stdout.readline().strip(), "held")
        return p

    def ids(self):
        with open(self.f, encoding="utf-8") as f:
            return sorted(d["id"] for d in json.load(f))

    def test_saves_at_once_are_all_kept(self):
        for p in [self.decide(n) for n in range(24)]:
            self.finish(p)
        self.assertEqual(self.ids(), ["CVE-2026-%04d" % n for n in range(24)])

    def test_a_save_waits_and_a_dead_holder_stops_nobody(self):
        holder = self.holder()
        p = self.decide(1)
        time.sleep(1.5)
        self.assertIsNone(p.poll(), "did not wait for the lock")
        self.assertFalse(os.path.exists(self.f))
        holder.kill()   # never released by the program itself
        self.finish(p)
        self.assertTrue(os.path.exists(self.f + ".lock"))
        self.finish(self.decide(2))
        self.assertEqual(self.ids(), ["CVE-2026-0001", "CVE-2026-0002"])


if __name__ == "__main__":
    sys.exit(unittest.main())
