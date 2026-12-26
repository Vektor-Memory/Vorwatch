#!/usr/bin/env python3
"""A good registry pull ends 0; the end-of-life lookup retries and never reads as clean when it fails."""
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import subprocess
import unittest
import urllib.error
from unittest import mock

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


def said(fn, *args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = fn(*args)
    return rc, out.getvalue()


@unittest.skipUnless(shutil.which("bash") and os.name != "nt", "needs bash")
class PullExit(unittest.TestCase):
    def checked(self, text):
        with open(os.path.join(BIN, "vorwatch"), encoding="utf-8") as f:
            src = f.read()
        fn = src[src.index("_checked() {"):src.index("cmd_helper() {")]
        script = 'cmd_helper() { printf "%s" "$SAID"; }\n' + fn + "_checked x >/dev/null\n"
        return subprocess.run(["bash", "-c", script], env=dict(os.environ, SAID=text)).returncode

    def test_good_pull_ends_0(self):
        pull = load("vorwatch-pull")
        scan = mock.Mock()
        scan.scan.main.return_value = 0
        with mock.patch.object(pull, "pull", return_value=("sha256:ab", 2)), \
             mock.patch.object(pull.nx, "load", return_value=scan):
            rc, out = said(pull.main, ["alpine"])
        self.assertEqual(rc, 0)
        self.assertIn("not verified", out)
        self.assertEqual(self.checked(out), 0, out)

    def test_unchecked_still_ends_2(self):
        self.assertEqual(self.checked("STAT\tx\t1\twas not checked\n"), 2)


class Eol(unittest.TestCase):
    good = json.dumps([{"cycle": "22", "eol": "2099-01-01"}]).encode()

    def setUp(self):
        self.m = load("vorwatch-eolscan")
        self.m._offline_check = lambda url: None
        self.m.PAUSES = (0, 0)

    def net(self, *answers):
        return mock.patch.object(self.m.urllib.request, "urlopen",
                                 side_effect=[io.BytesIO(a) if isinstance(a, bytes) else a for a in answers])

    def test_retries_then_reads(self):
        with self.net(TimeoutError("slow"), b"<html>", self.good) as n:
            self.assertEqual(self.m.cycles("nodejs")[0]["cycle"], "22")
        self.assertEqual(n.call_count, 3)

    def test_gives_up_says_not_checked_and_does_not_ask_again(self):
        with self.net(*[TimeoutError("slow")] * 3) as n:
            out = said(self.m.check_product, "nodejs", "nodejs", "22.1.0", None, False)[1]
            out += said(self.m.check_product, "nodejs", "image node:22", "22", None, False)[1]
        self.assertEqual(n.call_count, 3)
        self.assertEqual(out.count("was NOT checked"), 2, out)

    def test_404_is_not_retried_or_reported(self):
        with self.net(urllib.error.HTTPError("u", 404, "no", {}, None)) as n:
            self.assertEqual(said(self.m.check_product, "x", "x", "1", None, False)[1], "")
        self.assertEqual(n.call_count, 1)

    def test_failed_self_test_is_clear(self):
        with self.net(*[urllib.error.URLError("down")] * 3):
            out = said(self.m.main)[1]
        self.assertIn("ERR\tsoftware was NOT checked", out)
        self.assertNotIn("STAT", out)


if __name__ == "__main__":
    unittest.main()
