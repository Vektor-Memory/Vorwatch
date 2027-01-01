#!/usr/bin/env python3
"""r31 xd: an NVD answer with an odd record must not stop the library scan (nvd-pods). No network."""
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
_l = importlib.machinery.SourceFileLoader("s_r31xd", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-libscan"))
s = importlib.util.module_from_spec(importlib.util.spec_from_loader("s_r31xd", _l))
_l.exec_module(s)
m = s._more

LOCK = """PODS:
  - Sparkle (2.0.0)
  - Other (1.0.0)

SPEC REPOS:
  trunk:
    - Other
    - Sparkle
"""
CPE = "cpe:2.3:a:%s:%s:*:*:*:*:*:*:*:*"
GOOD = {"totalResults": 1, "vulnerabilities": [{"cve": {"id": "CVE-2000-0001", "vulnStatus": "Analyzed", "configurations": [
    {"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": CPE % ("o_project", "other"), "versionEndIncluding": "2.0"}]}]}]}}]}
ODD = (
    [{"nodes": [{"cpeMatch": ["not an object"]}]}],
    "not a list",
    [{"nodes": {"a": 1}}],
)


def spec(**source):
    return json.dumps({"source": source}).encode()


class Cloud:
    nvd = {}

    def allowed(self, name):
        return True, ""

    def call(self, name, url, what, **kw):
        if name == "nvd-pods":
            return Cloud.nvd.get(url.rsplit(":", 1)[1], {"totalResults": 0, "vulnerabilities": []})
        if "/Other/" in url:
            return spec(git="https://github.com/o/Other.git", tag="1.0.0")
        return spec(git="https://github.com/sparkle-project/Sparkle.git", tag="2.0.0")


def post(path, body, timeout=0):
    return {} if path == "/query" else {"results": [{} for _ in body["queries"]]}


class OddNvdRecord(unittest.TestCase):
    def setUp(self):
        self.was = s._cloud, s.post, s.CACHE, s.NVD_PAUSE
        self.tmp = tempfile.TemporaryDirectory()
        s._cloud, s.post, s.CACHE, s.NVD_PAUSE = Cloud, post, os.path.join(self.tmp.name, "cache.json"), 0
        pk = m.podfile_lock("Podfile.lock", lambda p: LOCK, None)
        self.pods = [(n, v, "Podfile.lock") for _, n, v in pk]

    def tearDown(self):
        s._cloud, s.post, s.CACHE, s.NVD_PAUSE = self.was
        self.tmp.cleanup()

    def test_odd_record_is_said_and_the_rest_is_kept(self):
        for conf in ODD:
            Cloud.nvd = {"other": GOOD, "sparkle": {"totalResults": 1, "vulnerabilities": [
                {"cve": {"id": "CVE-2000-0009", "configurations": conf}}]}}
            try:
                os.remove(os.path.join(self.tmp.name, "vorwatch-nvd-pods.json"))
            except FileNotFoundError:
                pass
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                hits = s.pod_scan(self.pods, False, False)        # before: AttributeError/TypeError ended the library scan
            text = out.getvalue()
            self.assertIn(("CocoaPods", "Other", "1.0.0", "Podfile.lock", ["CVE-2000-0001"]), hits, text)
            self.assertFalse([h for h in hits if h[1] == "Sparkle"], hits)
            self.assertIn("NVD's answer about sparkle could not be read", text)
            self.assertIn("1 were also compared with NVD", text)
            self.assertIn("1 not yet asked of NVD", text)
            self.assertIn("no pod is cleared", text)
            with open(os.path.join(self.tmp.name, "vorwatch-nvd-pods.json")) as f:
                self.assertEqual(sorted(json.load(f)), ["other"])     # the odd answer is not kept for a week


if __name__ == "__main__":
    unittest.main()
