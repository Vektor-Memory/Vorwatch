#!/usr/bin/env python3
"""Fleet reports: app and software findings from real exports arrive in the five-field form the viewers read.
Synthetic data; nothing is contacted."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VIEW = os.path.join(ROOT, "bin", "vorwatch-fleetview")

APP = ("HIGH APP-WATCH: files - /var/www/a.sql:1: database dump in a web folder\n"
       "      why it matters: w\n"
       "MEDIUM APP-WATCH: code - /srv/app.py:3: shell command built from input\n")
SOFTWARE = "SOFTWARE-EOL-WATCH: php 7.4 is out of support (ended 2022-11-28) - upgrade to a supported release\n"


class Rows(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.data, self.out = os.path.join(self.d, "data"), os.path.join(self.d, "fleet")
        os.makedirs(self.data)
        os.makedirs(self.out)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_FLEET")}
        self.env["VORWATCH_DIR"] = self.data

    def run_view(self, *args):
        r = subprocess.run([sys.executable, "-I", VIEW] + list(args), env=self.env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def test_app_and_software_findings_travel(self):
        for name, text in (("app-findings.txt", APP), ("software-findings.txt", SOFTWARE)):
            with open(os.path.join(self.data, name), "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
        self.run_view("export", os.path.join(self.out, "web1.json"), "--name", "web1")
        found = json.loads(self.run_view("view", self.out, "--json"))[0]["findings"]
        self.assertEqual([f[1:5] for f in found],
                         [["files", "HIGH", "/var/www/a.sql:1", "database dump in a web folder"],
                          ["code", "MEDIUM", "/srv/app.py:3", "shell command built from input"],
                          ["SOFTWARE-EOL-WATCH", "HIGH", "this server", "php 7.4 is out of support (ended 2022-11-28)"]])


if __name__ == "__main__":
    unittest.main()
