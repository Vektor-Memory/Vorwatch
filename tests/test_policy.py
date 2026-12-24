#!/usr/bin/env python3
"""The merge gate, the grade, the licence policy and the OWASP/CWE tags of vorwatch-ci."""
import importlib.machinery
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")
loader = importlib.machinery.SourceFileLoader("vw_policy", os.path.join(BIN, "vorwatch-policy"))
P = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(P)
RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def finding(sev, what="x", ignored=None, ranked="", category="other"):
    return {"sev": sev, "what": what, "ignored": ignored, "ranked": ranked, "category": category}


class Gate(unittest.TestCase):
    def test_default_follows_fail_on(self):
        g = P.base_gate(None, "HIGH", False, RANK, False)
        self.assertEqual(g["max"], {"CRITICAL": 0, "HIGH": 0, "MEDIUM": None, "LOW": None})
        self.assertFalse(P.breaches(g, [finding("MEDIUM"), finding("HIGH", ignored={"until": "x"})]))
        self.assertTrue(P.breaches(g, [finding("HIGH")]))

    def test_owner_may_loosen_but_explicit_fail_on_applies(self):
        owner = {"max": {"HIGH": 3}}
        self.assertEqual(P.base_gate(owner, "HIGH", False, RANK, False)["max"]["HIGH"], 3)
        self.assertEqual(P.base_gate(owner, "HIGH", True, RANK, False)["max"]["HIGH"], 0)

    def test_repository_only_tightens(self):
        base = P.base_gate({"known_exploited": True, "licences": {"allow": ["MIT"], "unknown": "fail"}},
                           "HIGH", True, RANK, True)
        got, ignored = P.tighten(base, {"max": {"HIGH": 9, "CRITICAL": None, "MEDIUM": 2}, "known_exploited": False,
                                        "new_only": False,
                                        "licences": {"allow": ["MIT", "GPL-3.0"], "deny": ["ISC"], "unknown": "report"}})
        self.assertEqual(got["max"], {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 2, "LOW": None})
        self.assertTrue(got["known_exploited"] and got["new_only"])
        self.assertEqual((got["licences"]["allow"], got["licences"]["deny"], got["licences"]["unknown"]),
                         (["MIT"], ["ISC"], "fail"))
        self.assertEqual(len(ignored), 6, ignored)

    def test_bad_policy_is_a_problem(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "p.json")
            for text in ("{", "[]", '{"maxx": {}}', '{"max": {"HIGH": -1}}', '{"known_exploited": "no"}'):
                with open(path, "w") as f:
                    f.write(text)
                self.assertTrue(P.read(path)[1], text)
            self.assertTrue(P.read(os.path.join(d, "none.json"))[1])

    def test_grade(self):
        self.assertEqual(P.grade([], "")[0], "A")
        self.assertEqual(P.grade([finding("MEDIUM")] * 5, "")[0], "B")
        self.assertEqual(P.grade([finding("MEDIUM")] * 6, "")[0], "C")
        self.assertEqual(P.grade([finding("HIGH")], "")[0], "D")
        self.assertEqual(P.grade([finding("LOW", ranked="known exploited (CISA KEV); x")], "")[0], "E")
        self.assertEqual(P.grade([], "a check did not run"), (None, "not graded: a check did not run"))

    def test_licence_expressions(self):
        allow, deny = {"mit", "apache-2.0"}, {"gpl-3.0"}
        for text, want in (("MIT", ""), ("Zlib", "not approved"), ("GPL-3.0-or-later", "denied"),
                           ("GPL-3.0 OR MIT", ""), ("MIT AND GPL-3.0", "denied"), ("(MIT OR Zlib) AND Apache-2.0", ""),
                           ("Zlib OR GPL-3.0", "not approved"), ("MIT AND", "not approved")):
            self.assertEqual(P.judge(text, allow, deny), want, text)
        self.assertEqual(P.judge("Zlib", None, deny), "")

    def test_tags(self):
        self.assertEqual(P.tags(finding("HIGH", "request input is built into a database query")),
                         ["CWE-89", "OWASP-A03:2021"])
        self.assertEqual(P.tags(finding("HIGH", "x", category="vuln")), ["OWASP-A06:2021"])
        self.assertEqual(P.tags(finding("LOW", "something else")), [])


class Job(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.repo, self.out = os.path.join(self.tmp, "repo"), os.path.join(self.tmp, "out")
        os.makedirs(self.repo)
        self.put("package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {
            "node_modules/a": {"version": "1.0.0", "license": "GPL-3.0"},
            "node_modules/b": {"version": "1.0.0"}}}))
        self.put("conf.py", "KEY = 'AKIA%s'\n" % ("Q7" * 8))

    def put(self, name, text, base=None):
        with open(os.path.join(base or self.repo, name), "w") as f:
            f.write(text)

    def ci(self, *args):
        env = dict(os.environ, VORWATCH_DIR=os.path.join(self.tmp, "vw"))
        for key in ("VORWATCH_POLICY", "GITHUB_BASE_REF", "CI_COMMIT_BRANCH", "CI_MERGE_REQUEST_DIFF_BASE_SHA",
                    "CI_MERGE_REQUEST_TARGET_BRANCH_NAME", "CI_MERGE_REQUEST_TARGET_BRANCH_SHA"):
            env.pop(key, None)
        r = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), self.repo, "--out", self.out]
                           + list(args), capture_output=True, text=True, env=env, timeout=600)
        with open(os.path.join(self.out, "vorwatch-triage.json"), encoding="utf-8") as f:
            return r.returncode, r.stdout, json.load(f)

    def test_gate_grade_licences_and_loosening(self):
        owner = os.path.join(self.tmp, "owner.json")
        self.put("owner.json", json.dumps({"licences": {"deny": ["GPL-3.0"]}, "max": {"HIGH": 0}}), self.tmp)
        self.put("vorwatch-policy.json", json.dumps({"max": {"HIGH": 99}}))
        code, out, report = self.ci("--policy", owner)
        self.assertEqual(code, 1, out)
        self.assertIn("would loosen the gate and was ignored: max HIGH 99", out)
        self.assertIn("denied: a 1.0.0 (GPL-3.0)", out)
        self.assertIn("unknown: b 1.0.0 (unknown)", out)
        self.assertIn("not graded", out)       # library advisories were not looked up
        self.assertIsNone(report["grade"])
        self.assertIn("grade rule:", out)
        self.assertIn("CWE-798", out)
        with open(os.path.join(self.out, "vorwatch.sarif"), encoding="utf-8") as f:
            self.assertIn("CWE-798", f.read())

    def test_broken_policy_and_missing_kev_are_not_a_pass(self):
        os.remove(os.path.join(self.repo, "conf.py"))
        code, out, _ = self.ci()
        self.assertEqual(code, 0, out)
        self.put("vorwatch-policy.json", "{")
        self.assertEqual(self.ci()[0], 2)
        self.put("vorwatch-policy.json", '{"known_exploited": true}')
        code, out, _ = self.ci()
        self.assertEqual(code, 2, out)
        self.assertIn("known exploited could not be checked", out)


if __name__ == "__main__":
    unittest.main()
