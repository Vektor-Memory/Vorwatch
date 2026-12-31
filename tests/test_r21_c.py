#!/usr/bin/env python3
"""round 21 (part c): secret leaks and a hang outside the code gate. Synthetic values, offline.
1. vorwatch status printed the "not checked" lines of the error-state files as they are (report masks them): a package
   manager's error with a repository address and its password reached the terminal in full.
2. gcommon.redact (every outside finding: vorwatch-ci console, GitLab secret report, triage JSON) left the value of an
   "Authorization: Basic ..." header in place.
3. A YAML block value under a key with a prefix (client_secret: |, db_password: >-) was not masked over lines.
4. A long run of dashes (a request path in one SSRF alert that joins every hit) made redact take minutes:
   the --NAME flag rule tried every dash."""
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")
PW = "Qz7vR2mK9pLx4WnT8sYb"                       # synthetic
BASIC = "YWRtaW46U3ludGhldGljUGFzczk5WHo="         # base64 of a synthetic admin:password


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


def env_for(home, **more):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("VORWATCH_", "GITHUB_", "CI_"))}
    env.update(HOME=home, VORWATCH_OFFLINE="true", VORWATCH_CONFIG=os.path.join(home, "none.conf"),
               http_proxy="http://127.0.0.1:9", https_proxy="http://127.0.0.1:9", **more)
    return env


class StatusGaps(unittest.TestCase):
    @unittest.skipIf(os.name != "posix", "the vorwatch command is a shell script for Linux")
    def test_status_masks_error_state(self):
        with tempfile.TemporaryDirectory() as d:
            data = os.path.join(d, "data")
            os.mkdir(data)
            err = "system packages of fedora 40 were NOT checked: `dnf updateinfo` failed with code 1: Curl error (6): " \
                  "https://repo:%s@rpm.example.invalid/x/repodata/repomd.xml" % PW
            for name in ("system-advisories-error-state.txt", "libs-error-state.txt", "software-error-state.txt"):
                with open(os.path.join(data, name), "w") as f:
                    f.write(err + "\nAuthorization: Basic %s\n" % BASIC)
            r = subprocess.run(["bash", os.path.join(BIN, "vorwatch"), "status"], capture_output=True, text=True, timeout=120,
                               env=env_for(d, VORWATCH_DIR=data))
            self.assertIn("Not checked - ", r.stdout)
            self.assertIn("rpm.example.invalid", r.stdout)
            self.assertNotIn(PW, r.stdout + r.stderr)
            self.assertNotIn(BASIC, r.stdout + r.stderr)


class OutsideFindings(unittest.TestCase):
    def test_gcommon_basic(self):
        g = load("vorwatch-gcommon")
        out = g.redact("request sent Authorization: Basic %s to /api" % BASIC)
        self.assertNotIn(BASIC, out)
        self.assertIn("Basic [redacted]", out)
        self.assertEqual(g.redact("basic auth is off"), "basic auth is off")

    def test_ci_with_sarif_basic(self):
        with tempfile.TemporaryDirectory() as d:
            src, out = os.path.join(d, "src"), os.path.join(d, "out")
            os.mkdir(src)
            with open(os.path.join(src, "a.py"), "w") as f:
                f.write("print(1)\n")
            sarif = os.path.join(d, "ext.sarif")
            loc = {"physicalLocation": {"artifactLocation": {"uri": "a.py"}, "region": {"startLine": 1}}}
            with open(sarif, "w") as f:
                json.dump({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Ext", "rules": [{"id": "dast-weak-login"}]}},
                           "results": [{"ruleId": "dast-weak-login", "level": "error", "locations": [loc],
                                        "message": {"text": "weak sign-in: the request with Authorization: Basic %s got 200" % BASIC}}]}]}, f)
            r = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), src, "--out", out, "--with", sarif,
                                "--fail-on", "NONE"], capture_output=True, text=True, timeout=300, env=env_for(d))
            text = r.stdout + r.stderr
            for name in os.listdir(out):
                with open(os.path.join(out, name), encoding="utf-8", errors="replace") as f:
                    text += f.read()
            self.assertIn("[redacted]", text)
            self.assertNotIn(BASIC, text)


class Redact(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c = load("vorwatch-cloud")

    def test_yaml_block_prefixed_key(self):
        for text in ("client_secret: |\n  %s\n" % PW, "app:\n  db_password: >-\n    %s\n    more\n  next: 1\n" % PW,
                     "app.secret:\n    %s\n" % PW):
            out = self.c.redact_secrets(text)
            self.assertNotIn(PW, out, text)
            self.assertEqual(out.count("\n"), text.count("\n"))
        self.assertIn("plain words", self.c.redact_secrets("description: |\n  plain words here\n"))

    def test_dash_run_is_fast(self):
        text = "CRITICAL: SSRF / cloud-metadata probe detected: " + " | ".join(
            "203.0.113.%d /169.254.169.254/%s" % (i, "-" * 8000) for i in range(1, 11))
        t = time.time()
        self.c.redact_secrets(text)
        self.c.redact(text)
        self.assertLess(time.time() - t, 3.0)
        self.assertNotIn(PW, self.c.redact_secrets("run --db-password %s now" % PW))
        self.assertNotIn(PW, self.c.redact_secrets("x --api-key %s" % PW))


if __name__ == "__main__":
    unittest.main()
