"""Verdicts, policy and history records must not hide or close a real finding (synthetic data only)."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(ROOT, "bin", name))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(m)
    return m


H, P = load("vorwatch-cvehistory"), load("vorwatch-policy")
E = {"id": "CVE-2099-1", "source": "libs", "package": "npm:left-pad", "name": "left-pad", "version": "1.0.0",
     "place": "/srv/a/package-lock.json", "aliases": "GHSA-a,CVE-2099-1"}
OK = {"id": "CVE-2099-1", "package": "npm:left-pad", "state": "false_positive", "detail": "why"}


class Verdicts(unittest.TestCase):
    def got(self, *listed):
        return H.decision(E, list(listed), "2099-06-01")

    def test_expired_later_verdict_ends_the_earlier_one(self):
        self.assertTrue(self.got(OK))
        self.assertIsNone(self.got(OK, dict(OK, state="accepted", expires="2099-05-01")))

    def test_advisory_id_without_a_package_closes_nothing(self):
        self.assertIsNone(self.got({k: v for k, v in OK.items() if k != "package"}))

    def test_what_triage_refuses_is_refused(self):
        self.assertIsNone(self.got(dict(OK, expires="2099-99-99")))
        self.assertIsNone(self.got(dict(OK, id=H.finding_id(E), version=1)))


class Policy(unittest.TestCase):
    def test_repository_cannot_switch_new_only_on(self):
        gate = P.base_gate({"new_only": False}, "HIGH", False, {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}, True)
        got, ignored = P.tighten(gate, {"new_only": True})
        self.assertFalse(got["new_only"])
        self.assertEqual(len(ignored), 1)


class History(unittest.TestCase):
    def status(self, eco, place, gap):
        d = tempfile.mkdtemp()
        line = "FIND\t%s\tleft-pad\t1.0.0\tGHSA-a\tHIGH\t1.3.0\t%s\tCVE-2099-1" % (eco, place)
        H.record(d, "libs", [line], "2099-01-01", roots=["/srv"])
        H.record(d, "libs", ["GAP\t" + gap], "2099-01-02", roots=["/srv"])
        return H.load(d)["entries"][0]["status"]

    def test_unread_places_are_not_called_gone(self):
        for eco, place, gap in (
                ("PyPI", "pip (installed)", "pip list failed (exit code 1), so packages installed with pip may be missing"),
                ("C/C++", "/srv/a/z.c", "copied libraries: 1 not compared, the file could not be read"),
                ("npm", "/srv/no-such/package-lock.json", "1 folder(s) could not be read, first: /srv/no-such")):
            self.assertEqual(self.status(eco, place, gap), "not_checked", gap)

    def test_damaged_entry_is_an_error_not_a_crash(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, H.FILE), "w") as f:
            f.write('{"entries": [1]}')
        self.assertEqual(H.main(["show", d]), 2)


if __name__ == "__main__":
    unittest.main()
