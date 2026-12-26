#!/usr/bin/env python3
"""`vorwatch fix-plan` and `vorwatch reach` run through the CLI, on an invented offline database. No network."""
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
_l = importlib.machinery.SourceFileLoader("vwdb", os.path.join(BIN, "vorwatch-osvdb"))
db = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwdb", _l))
_l.exec_module(db)


def record(vid, fixed, introduced="0", **more):
    events = [{"introduced": introduced}, {"fixed": fixed}]
    a = {"package": {"ecosystem": "npm", "name": "leftpadx"}, "ranges": [{"type": "SEMVER", "events": events}]}
    a.update(more)
    return {"id": vid, "modified": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "affected": [a]}


@unittest.skipIf(os.name != "posix", "the vorwatch command is a shell script for Linux")
class Cli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        t = self.tmp.name
        app = os.path.join(t, "app")
        os.makedirs(app)
        os.makedirs(os.path.join(t, "home"))
        with open(os.path.join(app, "package-lock.json"), "w") as f:
            json.dump({"lockfileVersion": 3, "packages": {
                "": {"dependencies": {"leftpadx": "^1"}}, "node_modules/leftpadx": {"version": "1.0.0"}}}, f)
        with open(os.path.join(app, "package.json"), "w") as f:
            json.dump({"dependencies": {"leftpadx": "^1"}}, f)
        with open(os.path.join(app, "main.js"), "w") as f:
            f.write("const lp = require('leftpadx');\nlp.padEvil('x');\n")
        zipped = os.path.join(t, "a.zip")
        with zipfile.ZipFile(zipped, "w") as z:      # 1.2.0 fixes the first one but has the second
            z.writestr("a.json", json.dumps(record("T-1", "1.2.0", ecosystem_specific={"affected_functions": ["padEvil"]})))
            z.writestr("b.json", json.dumps(record("T-2", "1.3.0", introduced="1.2.0")))
        db.sync(os.path.join(t, "db"), "npm", zipped)
        self.env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.path.join(t, "home"),
                    "VORWATCH_DIR": os.path.join(t, "data"), "VORWATCH_CONFIG": os.path.join(t, "none.conf"),
                    "VORWATCH_CLOUD_CONF": os.path.join(t, "cloud.conf"), "VORWATCH_LIB_ROOTS": app,
                    "VORWATCH_OSV_DB": os.path.join(t, "db"),
                    "http_proxy": "http://127.0.0.1:9", "https_proxy": "http://127.0.0.1:9"}

    def run_cli(self, *args):
        return subprocess.run(["bash", os.path.join(BIN, "vorwatch")] + list(args), env=self.env,
                              capture_output=True, text=True, timeout=120)

    def test_fix_plan_uses_the_database(self):
        r = self.run_cli("fix-plan")
        self.assertNotIn("unknown command", r.stderr)
        self.assertIn("leftpadx 1.0.0 [npm, direct]", r.stdout)
        self.assertIn("minimum safe: 1.3.0", r.stdout, r.stdout + r.stderr)
        self.assertIn("npm install leftpadx@1.3.0", r.stdout)
        self.assertNotIn("not checked: OSV", r.stdout)

    def test_fix_plan_unsynced_is_not_safe(self):
        self.env["VORWATCH_OSV_DB"] = os.path.join(self.tmp.name, "empty")
        r = self.run_cli("fix-plan")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("NOT CHECKED", r.stdout)

    def test_reach_compares_functions_from_the_database(self):
        r = self.run_cli("reach")
        row = [x for x in r.stdout.splitlines() if x.startswith("REACH\t") and "T-1" in x]
        self.assertTrue(row, r.stdout + r.stderr)
        self.assertIn("padEvil", row[0])

    def test_fix_plan_is_in_the_help(self):
        self.assertIn("vorwatch fix-plan", self.run_cli("help").stdout)
        self.assertIn("vorwatch fix-plan", self.run_cli("fix-plan", "--help").stdout)


if __name__ == "__main__":
    unittest.main()
