#!/usr/bin/env python3
"""ways a real finding was wrongly set aside: a baseline that kept an accepted finding, and two problems merged into one"""
import datetime
import importlib.machinery
import importlib.util
import json
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


ci = load("vorwatch-ci")
triage = ci.triage
norm = triage.vwg.norm_finding


class Triage(unittest.TestCase):
    def test_an_accepted_finding_is_new_again_when_the_ignore_runs_out(self):
        with tempfile.TemporaryDirectory() as tmp:
            finds = [norm("vorwatch", "code", "HIGH", "a.py:3", "input reaches a shell command")]
            decisions, base = os.path.join(tmp, "d.json"), os.path.join(tmp, "b.json")
            today = datetime.date.today()
            with open(decisions, "w") as f:
                json.dump([{"id": triage.fingerprint(finds[0]), "state": "accepted", "detail": "for now",
                            "expires": today.isoformat()}], f)
            entries = triage.triage([dict(f) for f in finds], decisions_file=decisions)[0]
            self.assertTrue(entries[0]["ignored"])
            ci.write_baseline(entries, base)
            later = triage.triage([dict(f) for f in finds], decisions_file=decisions,
                                  today=today + datetime.timedelta(days=1))[0]
            self.assertIsNone(ci.mark_new(later, base))
            self.assertTrue(later[0]["new"])

    def test_a_report_without_a_line_does_not_join_two_secrets(self):
        finds = [norm("vorwatch", "secrets", "HIGH", "a.env:%d" % n, "looks like it contains an API key") for n in (1, 9)]
        finds.append(norm("other", "secrets", "CRITICAL", "a.env", "a possible secret"))
        entries = triage.triage(finds)[0]
        self.assertEqual(2, len(entries))
        self.assertEqual({1, 9}, {e["line"] for e in entries})

    def test_a_report_without_a_package_does_not_join_two_packages(self):
        finds = [norm("vorwatch", "libs", "HIGH", "pom.xml", "%s has advisory" % p, ids=["CVE-2026-0001"], package=p,
                      version="1.0") for p in ("first", "second")]
        finds.append(norm("other", "libs", "CRITICAL", "pom.xml", "advisory", ids=["CVE-2026-0001"]))
        entries = triage.triage(finds)[0]
        self.assertEqual(["first", "second"], sorted(e["package"] for e in entries))


if __name__ == "__main__":
    unittest.main()
