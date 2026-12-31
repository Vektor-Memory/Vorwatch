#!/usr/bin/env python3
"""round 23 (part c): secret leaks, a hang and crashes outside the code gate. Synthetic values, offline.
1. A short "Authorization: Basic" value (6 to 11 characters) passed redact_secrets and gcommon.redact: report, export,
   triage, evidence, SARIF, fleet export, vorwatch ci --with and the Slack, Telegram and alert webhook messages.
   Only redact() (models, chat channels) had the round 22 rule.
2. A Cookie header's second and later pairs (Cookie: theme=dark; sessionid=VALUE) kept their value; and a "bearer: VALUE"
   setting was masked by redact() alone.
3. An error-state file in UTF-16 (a NUL after each letter) reached status, report, web page, evidence and triage in full:
   no rule matched the text with its NULs.
4. fleet view held forever on a named pipe among the reports (rsync -a copies them) and read a /dev/zero link until memory
   ran out.
5. A deeply nested logins.json, fleet .seen or evidence state file ended the command with a traceback (RecursionError)."""
import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")
DEEP = "[" * 200000 + "]" * 200000


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_r23c", os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


vwc = load("vorwatch-cloud")
vwg = load("vorwatch-gcommon")
MASKERS = {"redact_secrets": vwc.redact_secrets, "redact": vwc.redact, "gcommon.redact": vwg.redact}


def env_for(home, **more):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("VORWATCH_", "GITHUB_", "CI_"))}
    env.update(HOME=home, VORWATCH_OFFLINE="true", VORWATCH_CONFIG=os.path.join(home, "none.conf"),
               http_proxy="http://127.0.0.1:9", https_proxy="http://127.0.0.1:9", **more)
    return env


class Headers(unittest.TestCase):
    def test_short_basic(self):
        for line, value in (("Authorization: Basic dTpQcTd4", "dTpQcTd4"), ("Authorization: basic Ym9iOnM3cA", "Ym9iOnM3cA"),
                            ("Proxy-Authorization: Basic YWQ6WjNxOQ==", "YWQ6WjNxOQ"),
                            ('{"headers": {"authorization": "basic Ym9iOlE3dzI"}}', "Ym9iOlE3dzI")):
            for name, f in MASKERS.items():
                self.assertNotIn(value, f(line), "%s: %s" % (name, line))

    def test_cookie_pairs(self):
        for line, value in (("Cookie: theme=dark; sessionid=Zk3pQ9wLm2Rt7Xv4; lang=en", "Zk3pQ9wLm2Rt7Xv4"),
                            ('"Cookie": "a=1; session=Zk3pQ9wLm2Rt7Xv4"', "Zk3pQ9wLm2Rt7Xv4"),
                            ("Set-Cookie: sid=Zk3pQ9wLm2Rt7Xv4; Path=/; HttpOnly", "Zk3pQ9wLm2Rt7Xv4")):
            for name, f in MASKERS.items():
                self.assertNotIn(value, f(line), "%s: %s" % (name, line))
        kept = vwc.redact_secrets("Set-Cookie: sid=Zk3pQ9wLm2Rt7Xv4; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT; HttpOnly")
        self.assertIn("Path=/; Expires=Wed, 21 Oct 2026", kept)
        self.assertEqual(vwc.redact_secrets("the cookie: is set"), "the cookie: is set")

    def test_bearer_setting(self):
        for name, f in MASKERS.items():
            self.assertNotIn("Zk3pQ9wLm2Rt", f("bearer: Zk3pQ9wLm2Rt"), name)
        for text in ("bearer token is used", "bearer: none"):  # a short Basic value (YTpi is u:p) looks like a word, so it is masked
            self.assertEqual(vwc.redact_secrets(text), text)

    def test_linear(self):
        for text in ("bearer=" * 15000, "authorization: basic " * 5000, "Cookie: " + "a=b;" * 25000, "cookie:" * 15000,
                     "bearer: " + "1" * 100000):
            for name, f in MASKERS.items():
                t = time.time()
                f(text)
                self.assertLess(time.time() - t, 3, "%s on %r..." % (name, text[:20]))


class Utf16(unittest.TestCase):
    PW = "Hq7Zr2Lm9Wx4Tp8Kv3"     # synthetic

    def test_scrub(self):
        data = ("NOT checked: https://repo:%s@rpm.example.invalid/ and password=%s\n" % (self.PW, self.PW)).encode("utf-16")
        out = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-cloud"), "scrub"], input=data,
                             capture_output=True, timeout=60).stdout.decode("utf-8", "replace")
        self.assertNotIn(self.PW, out)
        self.assertIn("NOT checked", out)

    def test_state_gaps(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "libs-error-state.txt"), "wb") as f:
                f.write(("libs NOT checked: password=%s\n" % self.PW).encode("utf-16-le"))
            text = "\n".join(vwg.state_gaps(d)).replace(" ", "")
            self.assertNotIn(self.PW, text)
            self.assertIn("NOTchecked", text)

    def test_status(self):
        with tempfile.TemporaryDirectory() as home:
            data = os.path.join(home, "data")
            os.makedirs(data)
            with open(os.path.join(data, "libs-error-state.txt"), "wb") as f:
                f.write(("libs NOT checked: https://u:%s@pypi.example.invalid/simple\n" % self.PW).encode("utf-16"))
            for cmd in ("status", "report"):
                out = subprocess.run(["bash", os.path.join(BIN, "vorwatch"), cmd], capture_output=True, timeout=120,
                                     env=env_for(home, VORWATCH_DIR=data), stdin=subprocess.DEVNULL).stdout
                flat = out.replace(b"\0", b"").decode("utf-8", "replace").replace(" ", "")
                self.assertNotIn(self.PW, flat, cmd)


class Fleet(unittest.TestCase):
    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs named pipes")
    def test_pipe_and_device(self):
        with tempfile.TemporaryDirectory() as d:
            os.mkfifo(os.path.join(d, "s.json"))
            os.symlink("/dev/zero", os.path.join(d, "z.json"))
            p = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-fleetview"), "view", d],
                               capture_output=True, text=True, timeout=30, env=env_for(d))
            self.assertIn("s: could not be read", p.stdout)
            self.assertIn("z: could not be read", p.stdout)
            self.assertNotIn("Traceback", p.stderr)

    def test_deep_seen(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, ".seen"), "w") as f:
                f.write(DEEP)
            p = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-fleetview"), "view", d],
                               capture_output=True, text=True, timeout=60, env=env_for(d))
            self.assertNotIn("Traceback", p.stderr)


class Deep(unittest.TestCase):
    def test_logins_state(self):
        logins = load("vorwatch-logins")
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "logins.json")
            with open(path, "w") as f:
                f.write(DEEP)
            state, first, problem = logins.load_state(path)
            self.assertTrue(first)
            self.assertIn("could not be read", problem)

    @unittest.skipIf(os.name != "posix", "the vorwatch command is a shell script for Linux")
    def test_evidence_state(self):
        with tempfile.TemporaryDirectory() as home:
            data = os.path.join(home, "data")
            os.makedirs(data)
            with open(os.path.join(data, "app-raw.txt"), "w") as f:
                f.write("OK\tsecrets\nFIND\tsecrets\tHIGH\t/srv/app/.env:3\tsecret in file\tleak\trotate\t-\t-\n")
            for name in ("confirm.json", "app-scan.json"):
                with open(os.path.join(data, name), "w") as f:
                    f.write(DEEP)
            out = os.path.join(home, "ev.md")
            p = subprocess.run(["bash", os.path.join(BIN, "vorwatch"), "evidence", "--out", out], capture_output=True,
                               text=True, timeout=120, env=env_for(home, VORWATCH_DIR=data), stdin=subprocess.DEVNULL)
            self.assertNotIn("Traceback", p.stderr)
            self.assertNotIn("recursion", p.stdout + p.stderr)
            self.assertTrue(os.path.isfile(out))


if __name__ == "__main__":
    unittest.main()
