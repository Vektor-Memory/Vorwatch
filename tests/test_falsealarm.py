#!/usr/bin/env python3
"""triage false-alarm: records the judgement, writes a redacted report only when asked, uses no network."""
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import socket
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("vwt", os.path.join(BIN, "vorwatch-triage"))
vwt = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwt", loader))
loader.exec_module(vwt)

SECRETS = ("acme-corp", "PAYROLL_KEY", "10.9.8.7", "bob@", "hunter2222", "/srv", "billing.internal", "getInvoice")
CODE = ("FIND\tcode\tHIGH\t/srv/acme-corp/pay.py:41\trequest input reaches getInvoice as command or script text\t"
        "PAYROLL_KEY from billing.internal at 10.9.8.7 by bob@acme-corp.io password=hunter2222\tfix /srv/acme-corp\t-\n")
LIB = "FIND\tnpm\tlodash\t4.17.4\tCVE-2019-10744\tCRITICAL\t4.17.12\t/srv/acme-corp/package-lock.json\n"


class FalseAlarm(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.old = os.environ.get("VORWATCH_DIR")
        os.environ["VORWATCH_DIR"] = self.tmp.name
        self.scan = self.path("app-raw.txt")
        with open(self.scan, "w") as f:
            f.write("OK\tself-test\n" + CODE + LIB)
        finds = vwt.vwg.read_inputs([self.scan])[0]
        self.ids = {e["check"]: e["id"] for e in vwt.triage(finds)[0]}
        real = socket.socket

        def no_network(*a, **k):
            raise AssertionError("network used")
        socket.socket = no_network
        self.addCleanup(setattr, socket, "socket", real)

    def tearDown(self):
        if self.old is None:
            os.environ.pop("VORWATCH_DIR", None)
        else:
            os.environ["VORWATCH_DIR"] = self.old

    def path(self, name):
        return os.path.join(self.tmp.name, name)

    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = vwt.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def decisions(self):
        with open(self.path("decisions.json")) as f:
            return json.load(f)

    def test_marks_without_writing_a_report(self):
        before = set(os.listdir(self.tmp.name))
        self.assertEqual(self.run_main("false-alarm", self.ids["code"], "--reason", "not user input")[0], 0)
        self.assertEqual(set(os.listdir(self.tmp.name)) - before, {"decisions.json", "decisions.json.lock"})
        self.assertEqual(self.decisions()[0]["state"], "false_positive")
        entries = vwt.triage(vwt.vwg.read_inputs([self.scan])[0], decisions_file=self.path("decisions.json"))[0]
        self.assertEqual([e["check"] for e in entries if e["ignored"]], ["code"])

    def test_report_is_redacted(self):
        code, out, _ = self.run_main("false-alarm", self.ids["code"], "--reason",
                                     "see /srv/acme-corp/pay.py on billing.internal", "--report", self.path("r.json"))
        self.assertEqual(code, 0)
        with open(self.path("r.json")) as f:
            text = f.read()
        for secret in SECRETS + (self.ids["code"], "41"):
            self.assertNotIn(secret, text)
        data = json.loads(text)
        self.assertEqual((data["check"], data["severity"], data["file_type"]), ("code", "HIGH", ".py"))
        self.assertIn("request input reaches", data["what"])
        self.assertIn("Nothing was sent", out)

    def test_public_advisory_keeps_the_package(self):
        self.assertEqual(self.run_main("false-alarm", self.ids["libs"], "--reason", "dev only",
                                       "--report", self.path("r.json"))[0], 0)
        with open(self.path("r.json")) as f:
            data = json.load(f)
        self.assertEqual((data["package"], data["advisories"]), ("lodash", ["CVE-2019-10744"]))

    def test_refusals_record_nothing(self):
        with open(self.path("mine.txt"), "w") as f:
            f.write("keep")
        for args in ((self.ids["code"],), ("v00000000000", "--reason", "x"),
                     (self.ids["code"], "--reason", "x", "--report", self.path("mine.txt")),
                     (self.ids["code"], "--reason", "x", "--report")):
            self.assertEqual(self.run_main("false-alarm", *args)[0], 2, args)
        self.assertFalse(os.path.exists(self.path("decisions.json")))
        with open(self.path("mine.txt")) as f:
            self.assertEqual(f.read(), "keep")


if __name__ == "__main__":
    unittest.main()
