#!/usr/bin/env python3
"""Round 41 rb-03: a report or .failed- name with a trailing newline passed the name rule ($ matches before a
final newline) and printed a forged line in `fleet view`. Synthetic data; nothing is contacted."""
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


class Names(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "Windows allows no newline in a file name")
    def test_newline_names_are_refused(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        name = "web1\n"
        body = {"format": 1, "server": name, "time": int(time.time()), "sources": {}}
        with open(os.path.join(d, name + ".json"), "w", encoding="utf-8") as f:
            json.dump({"body": body}, f)
        open(os.path.join(d, ".failed-web2\n"), "w").close()
        env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_FLEET")}
        rows = json.loads(subprocess.run([sys.executable, "-I", VIEW, "view", d, "--json"], env=env, capture_output=True, text=True, timeout=60).stdout)
        for r in rows:
            if "\n" in r["server"]:
                self.assertTrue(r["problem"] and not r["findings"], r)
        self.assertFalse(any(r["server"] == "web2\n" for r in rows), rows)
        out = subprocess.run([sys.executable, "-I", VIEW, "view", d], env=env, capture_output=True, text=True, timeout=60).stdout
        self.assertFalse(any(l.startswith(":") for l in out.splitlines()), out)


if __name__ == "__main__":
    unittest.main()
