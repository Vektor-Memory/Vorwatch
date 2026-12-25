#!/usr/bin/env python3
"""SSH password sign-in, open counts against logged alerts, OSV pages for system packages, apt fix commands,
ConanCenter. No network."""
import builtins
import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from contextlib import redirect_stdout
from unittest import mock

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
with open(os.path.join(BIN, "vorwatch"), encoding="utf-8") as _f:
    SCRIPT = _f.read().replace("\r\n", "\n")
LINUX = os.name != "nt" and shutil.which("bash")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


def shell_function(name):
    start = SCRIPT.index("\n%s() {" % name) + 1
    return SCRIPT[start:SCRIPT.index("\n}\n", start) + 3]


@unittest.skipUnless(LINUX, "needs bash on Linux")
class Ssh(unittest.TestCase):
    def findings(self, conf):
        code = "sudo() { return 1; }\nsshd() { printf '%s\\n' \"$CONF\"; }\n" + shell_function("_ssh_findings") + "_ssh_findings\n"
        return subprocess.run(["bash", "-c", code], env=dict(os.environ, CONF=conf), capture_output=True, text=True).stdout

    def test_password_sign_in(self):
        self.assertIn("SSH password sign-in is enabled", self.findings("passwordauthentication yes"))
        self.assertEqual(self.findings("passwordauthentication no\nkbdinteractiveauthentication no\nusepam yes"), "")

    def test_keyboard_interactive(self):
        self.assertIn("keyboard-interactive", self.findings("passwordauthentication no\nkbdinteractiveauthentication yes\nusepam yes"))

    def test_key_required_as_well(self):
        self.assertEqual(self.findings("passwordauthentication yes\nauthenticationmethods publickey,password"), "")
        self.assertIn("enabled", self.findings("passwordauthentication yes\nauthenticationmethods publickey password"))


class Pages(unittest.TestCase):
    def scan(self, packages, answer):
        """the python inside scan_vulnerabilities, run with a made-up OSV.dev"""
        body = shell_function("scan_vulnerabilities")
        start = body.index("python3 -I -c '") + len("python3 -I -c '")
        code = body[start:body.index("' 2>/dev/null)", start)]
        asked = []

        def urlopen(req, timeout=0):
            queries = json.loads(req.data.decode())["queries"]
            asked.append(queries)
            return io.BytesIO(json.dumps({"results": [answer(q) for q in queries]}).encode())

        real = builtins.open

        def fake_open(path, *a, **k):
            return io.StringIO('ID=debian\nVERSION_ID="12"\n') if path == "/etc/os-release" else real(path, *a, **k)

        out, status = io.StringIO(), 0
        stdin = io.StringIO("".join(p + "\n" if "\t" in p else "%s\t1.0\n" % p for p in packages))
        with mock.patch.object(urllib.request, "urlopen", urlopen), mock.patch.object(builtins, "open", fake_open), \
                mock.patch.object(sys, "stdin", stdin), redirect_stdout(out):
            try:
                exec(code, {})
            except SystemExit as e:
                status = e.code
        return out.getvalue().splitlines(), status, asked

    def test_next_page_is_read(self):
        def answer(q):
            if q["package"]["name"] != "openssl":
                return {}
            if q.get("page_token") == "t2":
                return {"vulns": [{"id": "CVE-B"}]}
            return {"vulns": [{"id": "CVE-A"}], "next_page_token": "t2"}

        lines, status, asked = self.scan(["bash", "openssl"], answer)
        self.assertEqual(lines, ["openssl 1.0: CVE-A,CVE-B"])
        self.assertEqual((status, len(asked)), (0, 2))

    def test_asked_by_source_and_reported_on_the_binaries(self):
        def answer(q):
            known = {("openssl", "3.0-1"): "CVE-A", ("linux", "6.1-1"): "CVE-K"}
            found = known.get((q["package"]["name"], q["version"]))
            return {"vulns": [{"id": found}]} if found else {}

        lines, status, asked = self.scan(["libssl3\t3.0-1+b1\topenssl\t3.0-1", "openssl\t3.0-1\topenssl\t3.0-1",
                                          "openssl\t3.0-1\topenssl\t3.0-1",
                                          "linux-image-6.1-amd64\t6.1-1\tlinux-signed-amd64\t6.1+1"], answer)
        self.assertEqual(lines, ["libssl3 3.0-1+b1: CVE-A", "linux-image-6.1-amd64 6.1-1: CVE-K", "openssl 3.0-1: CVE-A"])
        self.assertEqual((status, len(asked[0])), (0, 2))

    @unittest.skipUnless(LINUX, "needs bash on Linux")
    def test_shared_advisories_are_counted_and_shown_once(self):
        text = "libssl3 3.0: A,B\nopenssl 3.0: A,B\ncurl 8: B\n"
        run = lambda name: subprocess.run(["bash", "-c", shell_function(name) + name + "\n"], input=text,
                                          capture_output=True, text=True).stdout.strip()
        self.assertEqual(run("_distinct_ids"), "2")
        self.assertEqual(run("_group_findings"), "libssl3, openssl 3.0: A,B\ncurl 8: B")

    def test_more_than_a_thousand_packages(self):
        lines, status, asked = self.scan(["p%d" % i for i in range(1201)],
                                         lambda q: {"vulns": [{"id": "X"}]} if q["package"]["name"] == "p1200" else {})
        self.assertEqual(lines, ["p1200 1.0: X"])
        self.assertEqual([len(a) for a in asked], [500, 500, 201])

    def test_endless_pages_are_reported(self):
        lines, status, _ = self.scan(["a"], lambda q: {"vulns": [{"id": "X"}], "next_page_token": "again"})
        self.assertEqual(status, 5)
        self.assertEqual(len(lines), 1)


class AptFix(unittest.TestCase):
    @unittest.skipUnless(LINUX, "needs bash on Linux")
    def test_report_command(self):
        code = shell_function("_apt_fix") + "_apt_fix\n"
        got = subprocess.run(["bash", "-c", code], input="openssl 3.0: A\ncurl 8: B\nx;id 1: C\nopenssl 3.0: A\n",
                             capture_output=True, text=True).stdout.strip()
        self.assertEqual(got, "sudo apt-get update && sudo apt-get install --only-upgrade openssl curl")

    def test_vorwatch_fix(self):
        h = load("vorwatch-cvehistory")
        with tempfile.TemporaryDirectory() as d:
            h.record(d, "os", ["openssl 3.0.2: UBUNTU-CVE-2024-1", "bash 5.1: UBUNTU-CVE-2024-2"], "2099-01-01",
                     False, False, [], None)
            h.apt_upgradable = lambda: {"openssl"}
            out = io.StringIO()
            with redirect_stdout(out):
                h.main(["fix", d])
        self.assertIn("\nsudo apt-get install --only-upgrade openssl\n", out.getvalue())
        self.assertNotIn("--only-upgrade bash", out.getvalue())
        self.assertEqual(h.fix_command("os", "a;id", "", "apt"), "")


class Conan(unittest.TestCase):
    def test_listed_but_not_asked(self):
        # OSV.dev holds no ConanCenter advisories, so an empty answer must not read as clean
        lib = load("vorwatch-libscan")
        self.assertIn("ConanCenter", lib.ECOSYSTEMS)
        self.assertIn("ConanCenter", lib.NO_ADVISORIES)


@unittest.skipUnless(LINUX, "needs bash on Linux")
class Headline(unittest.TestCase):
    def report(self, d, *args):
        env = dict(os.environ, VORWATCH_DIR=d, HOME=d, VORWATCH_CONFIG=os.path.join(d, "none.conf"), VORWATCH_OFFLINE="true")
        return subprocess.run(["bash", os.path.join(BIN, "vorwatch"), "report"] + list(args), env=env,
                              capture_output=True, text=True, timeout=120).stdout

    def write(self, d, name, text):
        with open(os.path.join(d, name), "w") as f:
            f.write(text)

    def test_open_counts_with_an_empty_log(self):
        with tempfile.TemporaryDirectory() as d:
            self.write(d, "libs-stats.txt", "npm: 2 packages\n")
            self.write(d, "libs-findings.txt", "FIND\tnpm\ta\t1\tG-1\tHIGH\t2\t/x\t\nFIND\tnpm\tb\t1\tG-2\tLOW\t2\t/x\t\n")
            self.write(d, "hardening-state.txt", "SSH password sign-in is enabled\n")
            out = self.report(d)
            self.assertRegex(out, r"Library vulnerabilities:\s+2\n")
            self.assertRegex(out, r"of those critical or high:\s+1\n")
            self.assertRegex(out, r"Server settings and state:\s+1\n")
            self.assertRegex(out, r"Application findings:\s+not checked yet\n")
            self.assertIn("Alerts Logged (all)", out)
            self.assertRegex(out, r"Total alerts logged:\s+0\n")
            got = json.loads(self.report(d, "--json"))
            self.assertEqual(got["open"]["libraries"], 2)
            self.assertEqual(got["open"]["server"], 1)
            self.assertIsNone(got["open"]["application"])
            self.assertEqual(got["summary"]["total_alerts"], 0)


if __name__ == "__main__":
    unittest.main()
