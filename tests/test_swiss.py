"""evidence bundle, attest and slim."""
import csv
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(m)
    return m


bundle, attest, slim, history = map(load, ("vorwatch-bundle", "vorwatch-attest", "vorwatch-slim", "vorwatch-cvehistory"))


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(text)


def quiet(fn, *a):
    out = io.StringIO()
    with redirect_stdout(out), redirect_stderr(out):
        rc = fn(*a)
    return rc, out.getvalue()


def rows(path):
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


class Bundle(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.out = os.path.join(self.d, "out")

    def test_files_and_contents(self):
        find = "FIND\tnpm\tleft-pad\t1.0.0\tGHSA-a\tHIGH\t1.3.0\t/srv/a/package-lock.json\tCVE-2099-1"
        history.record(self.d, "libs", [find], "2099-01-01", roots=["/srv"])
        write(os.path.join(self.d, "extra-findings.txt"), "host\tssh\tHIGH\t/etc/x\t=cmd()\twhy\tfix it\n")
        write(os.path.join(self.d, "alerts.log"), "[2099-01-02 10:00:00] ALERT: new port\n")
        rc, out = quiet(bundle.main, [self.d, "--out", self.out, "--no-sbom"])
        self.assertEqual(rc, 2, out)     # the SBOM was left out, so it is not a full result
        plan = rows(os.path.join(self.out, "action-plan.csv"))
        self.assertEqual(plan[0]["planned_action"], "npm install left-pad@1.3.0")
        self.assertEqual(plan[1]["weakness"], "'=cmd()")
        self.assertEqual([r["event"] for r in rows(os.path.join(self.out, "handling-log.csv"))], ["found", "alert"])
        with open(os.path.join(self.out, "README.txt")) as f:
            text = f.read()
        self.assertIn("helps gather evidence", text)
        self.assertIn("SBOM: left out", text)
        for name in ("control-map.csv", "incident-report.md"):
            self.assertTrue(os.path.getsize(os.path.join(self.out, name)))

    def test_nothing_saved_is_not_checked(self):
        rc, out = quiet(bundle.main, [self.d, "--out", self.out, "--no-sbom"])
        with open(os.path.join(self.out, "README.txt")) as f:
            self.assertIn("CVE history: not checked", f.read())
        self.assertEqual(rc, 2)

    def test_never_writes_into_an_existing_folder(self):
        rc, out = quiet(bundle.main, [self.d, "--out", self.d, "--no-sbom"])
        self.assertEqual(rc, 2)
        self.assertEqual(os.listdir(self.d), [])


class Attest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.art = os.path.join(self.d, "app.bin")
        write(self.art, "built")
        write(os.path.join(self.d, "go.sum"), "x\n")

    def test_statement(self):
        rc, out = quiet(attest.main, [self.art, "--source", self.d, "--builder", "urn:me"])
        self.assertEqual(rc, 0, out)
        self.assertIn("NOT signed", out)
        with open(self.art + ".intoto.json") as f:
            s = json.load(f)
        self.assertEqual(s["_type"], "https://in-toto.io/Statement/v1")
        self.assertEqual(s["predicateType"], "https://slsa.dev/provenance/v1")
        self.assertEqual(s["subject"][0]["digest"]["sha256"], hashlib.sha256(b"built").hexdigest())
        self.assertEqual(s["predicate"]["runDetails"]["builder"]["id"], "urn:me")
        self.assertIn("go.sum", [x["name"] for x in s["predicate"]["buildDefinition"]["resolvedDependencies"]])
        self.assertEqual(quiet(attest.main, [self.art])[0], 2)     # never replaced

    def test_signing(self):
        calls, real, which = [], attest.subprocess.run, attest.shutil.which

        def fake(cmd, **k):
            calls.append(cmd)
            if "--use-signing-config=false" in cmd:
                return subprocess.CompletedProcess(cmd, 1, stderr="Error: unknown flag: --use-signing-config")
            write(cmd[cmd.index("--bundle") + 1], "{}")
            return subprocess.CompletedProcess(cmd, 0, stderr="")

        try:
            attest.subprocess.run, attest.shutil.which = fake, lambda n: "cosign"
            rc, out = quiet(attest.main, [self.art, "--sign", "--key", "my.key"])
            self.assertEqual(rc, 0, out)
            self.assertTrue(all("--tlog-upload=false" in c and "my.key" in c for c in calls))
            attest.shutil.which = lambda n: None
            rc, out = quiet(attest.main, [self.art, "--sign", "--key", "k", "--out", os.path.join(self.d, "b.json")])
            self.assertEqual(rc, 2)
            self.assertIn("NOT signed", out)
        finally:
            attest.subprocess.run, attest.shutil.which = real, which

    def test_sign_needs_a_key(self):
        self.assertEqual(quiet(attest.main, [self.art, "--sign"])[0], 2)


class Slim(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        status, auto = "", ""
        for name, extra, path, by_apt in (
                ("orphan", "", "/usr/bin/orphan", True), ("used", "", "/usr/bin/used", True),
                ("libx", "", "/usr/lib/libx.so", True), ("app", "Depends: libx (>= 1)\n", "/usr/bin/app", True),
                ("daemon", "", "/lib/systemd/system/daemon.service", True), ("mine", "", "/usr/bin/mine", False),
                ("base", "Priority: required\n", "/usr/bin/base", True)):
            status += "Package: %s\nStatus: install ok installed\nVersion: 1\n%s\n" % (name, extra)
            auto += "Package: %s\nAuto-Installed: %d\n\n" % (name, by_apt)
            write(os.path.join(self.d, "var/lib/dpkg/info/%s.list" % name), "/usr\n%s\n" % path)
        write(os.path.join(self.d, "var/lib/dpkg/status"), status)
        write(os.path.join(self.d, "var/lib/apt/extended_states"), auto)
        write(os.path.join(self.d, "proc/1/cmdline"), "/bin/used\0")
        write(os.path.join(self.d, "proc/1/maps"), "")

    def test_suggestions(self):
        r = slim.look(self.d)
        self.assertEqual(sorted(x["package"] for x in r["suggestions"]), ["app", "orphan"])
        self.assertEqual((r["left_out_installed_by_hand"], r["left_out_may_start_by_itself"]), (1, 1))
        self.assertIn("mine", [x["package"] for x in slim.look(self.d, True)["suggestions"]])

    def test_no_dpkg_is_not_checked(self):
        os.environ["VORWATCH_SYS_ROOT"] = tempfile.mkdtemp()
        try:
            rc, out = quiet(slim.main, [])
        finally:
            del os.environ["VORWATCH_SYS_ROOT"]
        self.assertEqual(rc, 2)
        self.assertIn("NOT CHECKED", out)


if __name__ == "__main__":
    unittest.main()
