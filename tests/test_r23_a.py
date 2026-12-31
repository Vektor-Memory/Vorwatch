#!/usr/bin/env python3
"""round 23 (part a): the round 22 fix masked a short sign-in header value in redact() alone (chat alerts, models).
1. redact_secrets (report, export, SARIF, webhooks, e-mail, send), gcommon.redact (vorwatch-ci console and --with outputs,
   triage, hits), vorwatch-mcp and vorwatch status still printed "Authorization: Basic dTpwdzE=" (u:pw1) and any Basic or
   Bearer value under 12 characters, and a quoted "authorization": "Bearer ..." in JSON.
2. A Cookie header's later pairs (a=1; session=VALUE) were printed whole by every path.
3. vorwatch-mcp's own name=value rule had an open [...]* before the keyword: a long run of word characters or dashes (an
   SSRF alert line in alerts.log) took about 10 s for each line cleaned, so one history call ran for minutes.
Synthetic values, offline."""
import base64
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
SHORT = [base64.b64encode(c.encode()).decode() for c in ("a:b", "ab:cd", "u:pw1")] + ["Ab3dEf", "Ab3dEf7h", "Ab3dEf7hJ2k"]   # synthetic
SESSION = "Zx9Qw2Er7Ty4Ui1Op"                                                                                         # synthetic


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_r23a", os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


def env_for(home, **more):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("VORWATCH_", "GITHUB_", "CI_"))}
    env.update(HOME=home, VORWATCH_OFFLINE="true", VORWATCH_CONFIG=os.path.join(home, "none.conf"),
               http_proxy="http://127.0.0.1:9", https_proxy="http://127.0.0.1:9", **more)
    return env


def shapes(v):
    return ("Authorization: Basic %s" % v, "authorization:basic %s" % v, "AUTHORIZATION :  BASIC  %s" % v,
            "Proxy-Authorization: Basic %s" % v, "Authorization: Bearer %s" % v, "Authorization:\tBearer\t%s" % v,
            "Authorization: Token %s" % v, "Authorization: Negotiate %s" % v, '{"Authorization": "Basic %s"}' % v,
            '{"authorization":"Bearer %s"}' % v, "Authorization: 'Basic %s'" % v, "headers:\n  Authorization: Basic %s\n" % v,
            "curl -H 'Authorization: Basic %s' http://127.0.0.1/" % v, "Authorization=Basic %s" % v)


class Everywhere(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        g = load("vorwatch-gcommon")
        cls.fns = {"cloud.redact": g.vwc.redact, "redact_secrets": g.vwc.redact_secrets, "gcommon": g.redact,
                   "mcp": load("vorwatch-mcp").redact, "chat": load("vorwatch-notify-chat").clean}

    def test_short_header_values(self):
        bad = []
        for name, fn in self.fns.items():
            for v in SHORT:
                for s in shapes(v):
                    if v.rstrip("=") in fn(s):
                        bad.append((name, s))
        self.assertEqual(bad, [])

    def test_later_cookie_pair(self):
        for name, fn in self.fns.items():
            for s in ("Cookie: a=1; session=%s" % SESSION, "Cookie: _ga=GA1.2.3; theme=dark; sessionid=%s; x=1" % SESSION,
                      "cookie: lang=en;auth_token=%s" % SESSION):
                self.assertNotIn(SESSION, fn(s), (name, s))
            if name != "mcp":   # vorwatch-mcp takes out a whole Cookie header, as before
                self.assertIn("theme=dark", fn("Cookie: theme=dark; lang=en"), name)

    def test_cookie_rule_is_fast(self):
        t = time.time()
        for s in ("Cookie: " + "a=b; " * 20000, "Cookie: " + " ;" * 50000, ("Cookie: a=1; " + "b" * 190 + "; \n") * 400):
            for fn in self.fns.values():
                fn(s)
        self.assertLess(time.time() - t, 15.0)

    def test_words_kept(self):
        for name, fn in self.fns.items():
            self.assertIn("Authorization header", fn("send the Authorization header"), name)
            self.assertNotIn("[redacted]]", fn("Authorization: Basic [redacted]"), name)
        self.assertIn("basic authentication", self.fns["cloud.redact"]("basic authentication is off"))


class Outputs(unittest.TestCase):
    def test_ci_with_sarif_short_basic(self):
        with tempfile.TemporaryDirectory() as d:
            src, out = os.path.join(d, "src"), os.path.join(d, "out")
            os.mkdir(src)
            with open(os.path.join(src, "a.py"), "w") as f:
                f.write("print(1)\n")
            sarif = os.path.join(d, "ext.sarif")
            loc = {"physicalLocation": {"artifactLocation": {"uri": "a.py"}, "region": {"startLine": 1}}}
            text = "weak sign-in: Authorization: Basic %s got 200, Authorization: Bearer %s too" % (SHORT[2], SHORT[4])
            with open(sarif, "w") as f:
                json.dump({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Ext", "rules": [{"id": "dast-weak-login"}]}},
                           "results": [{"ruleId": "dast-weak-login", "level": "error", "locations": [loc],
                                        "message": {"text": text}}]}]}, f)
            r = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), src, "--out", out, "--with", sarif,
                                "--fail-on", "NONE"], capture_output=True, text=True, timeout=300, env=env_for(d))
            text = r.stdout + r.stderr
            for name in os.listdir(out):
                with open(os.path.join(out, name), encoding="utf-8", errors="replace") as f:
                    text += f.read()
            self.assertIn("weak sign-in", text)
            self.assertNotIn(SHORT[2].rstrip("="), text)
            self.assertNotIn(SHORT[4], text)

    @unittest.skipIf(os.name != "posix", "the vorwatch command is a shell script for Linux")
    def test_status_short_basic(self):
        with tempfile.TemporaryDirectory() as d:
            data = os.path.join(d, "data")
            os.mkdir(data)
            with open(os.path.join(data, "libs-error-state.txt"), "w") as f:
                f.write("libraries NOT checked: proxy said 407 to Authorization: Basic %s\n" % SHORT[2])
            r = subprocess.run(["bash", os.path.join(BIN, "vorwatch"), "status"], capture_output=True, text=True, timeout=120,
                               env=env_for(d, VORWATCH_DIR=data))
            self.assertIn("Not checked - ", r.stdout)
            self.assertNotIn(SHORT[2].rstrip("="), r.stdout + r.stderr)


class McpSpeed(unittest.TestCase):
    def test_long_runs_are_fast(self):
        m = load("vorwatch-mcp")
        t = time.time()
        for s in ("-" * 12000, "a" * 12000, "a_" * 6000, "/" + "-" * 11000 + "password"):
            m.clean(s)
        self.assertLess(time.time() - t, 3.0)
        for s in ("DB_PASSWORD=Qz7vR2mK9pLx", "my_client_secret: Qz7vR2mK9pLx", '"api_key": "Qz7vR2mK9pLx"'):
            self.assertNotIn("Qz7vR2mK9pLx", m.redact(s), s)

    def test_history_alerts_long_lines(self):
        with tempfile.TemporaryDirectory() as d:
            data = os.path.join(d, "data")
            os.mkdir(data)
            open(os.path.join(data, "baseline.txt"), "w").close()
            with open(os.path.join(data, "alerts.log"), "w") as f:
                for i in range(8):
                    f.write("[2026-12-29 10:%02d] ALERT: SSRF probe from 203.0.113.%d: /%s\n" % (i, i, "-" * 12000))
            req = ('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}\n'
                   '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"history","arguments":{"kind":"alerts"}}}\n')
            t = time.time()
            r = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-mcp"), "--data", data], input=req,
                               capture_output=True, text=True, timeout=120, env=env_for(d))
            self.assertLess(time.time() - t, 20)
            self.assertEqual(r.stdout.count('"jsonrpc"'), 2)


if __name__ == "__main__":
    unittest.main()
