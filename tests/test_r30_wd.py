"""round 30 (wd): attached curl -u user:pw and mosquitto -P are masked on every output; Vorwatch's own
"NAME: also unset" wording is not redacted. python3 -I test_r30_wd.py. Planted values are built from pieces."""
import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import unittest

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


sys.dont_write_bytecode = True
vwc, mcp, gc = load("vorwatch-cloud"), load("vorwatch-mcp"), load("vorwatch-gcommon")
PW = "Fk" + "9q" + "Zt" + "3w" + "Xv"
FUNCS = (vwc.redact_secrets, vwc.redact, mcp.redact, gc.redact)


class Leaks(unittest.TestCase):
    def test_attached_curl_user(self):
        for text in ("curl -s -ubob:%s http://127.0.0.1/" % PW, "wget -ubob:%s x" % PW, "curl -u:%s x" % PW,
                     "curl -su bob:%s x" % PW, "curl -sSubob:%s x" % PW):
            for f in FUNCS:
                self.assertNotIn(PW, f(text), (f.__qualname__, text))

    def test_mosquitto_password(self):
        text = "mosquitto_pub -h 127.0.0.1 -P %s -u u -t t -m hi" % PW
        for f in (vwc.redact_secrets, vwc.redact, mcp.redact, gc.redact):
            self.assertNotIn(PW, f(text), f.__qualname__)

    def test_sonarqube_token(self):
        token = "squ_" + "0123456789abcdef" * 2 + "01234567"
        for f in FUNCS:
            self.assertNotIn(token[4:], f("<sonar.login>%s</sonar.login>" % token), f.__qualname__)

    def test_export_junit(self):
        line = "[2026-01-01 00:00:00 UTC] ALERT: PROCESS-WATCH: curl -ubob:%s http://127.0.0.1/\n" % PW
        p = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-export"), "junit"], input=line.encode(),
                           capture_output=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertNotIn(PW.encode(), p.stdout)

    def test_kept(self):
        for text in ("docker run -u 1000:1000 img", "docker run -u1000:1000 img"):
            self.assertEqual(vwc.redact_secrets(text), text)


class OverRedaction(unittest.TestCase):
    def test_also_unset(self):
        for f in (vwc.redact_secrets, mcp.redact, gc.redact):
            self.assertEqual(f("nosecret: also unset"), "nosecret: also unset", f.__qualname__)
        self.assertIn("also unset", vwc.redact("secret-store: also unset: X"))

    def test_value_also_still_masked(self):
        for f in FUNCS:
            self.assertNotIn(PW, f("password: also%s" % PW))
            self.assertNotIn(PW, f("secret=%s" % PW))


if __name__ == "__main__":
    unittest.main()
