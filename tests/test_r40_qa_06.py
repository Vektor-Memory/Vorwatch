#!/usr/bin/env python3
"""qa-06: cvehistory used decisions that triage and the dashboard refuse (accepted until 9999, not_affected with no
justification, an unknown justification) in its VEX, and a number in expires stopped it with a TypeError.
Synthetic history entry."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")

_l = importlib.machinery.SourceFileLoader("vwc_r40_qa_06", os.path.join(BIN, "vorwatch-cvehistory"))
c = importlib.util.module_from_spec(importlib.util.spec_from_loader(_l.name, _l))
_l.exec_module(c)

E = {"id": "CVE-2024-0001", "source": "os", "package": "openssl", "version": "1.0", "aliases": "",
     "place": "dpkg", "name": "openssl"}
TODAY = "2026-12-31"


class Rules(unittest.TestCase):
    def test_refused_as_triage_refuses(self):
        for d in ({"state": "accepted", "detail": "x", "expires": "9999-12-31"},
                  {"state": "accepted", "detail": "x", "expires": "20270101"},
                  {"state": "not_affected", "detail": "x"},
                  {"state": "not_affected", "detail": "x", "justification": "trust_me"},
                  {"state": "false_positive", "detail": ["x"]}):
            self.assertIsNone(c.decision(E, [dict(d, id="CVE-2024-0001", package="openssl")], TODAY), d)

    def test_number_in_expires_does_not_stop_it(self):
        d = {"id": "CVE-2024-0001", "state": "false_positive", "detail": "x", "expires": 20991231}
        self.assertIsNone(c.decision(E, [dict(d, package="openssl")], TODAY))

    def test_usable_ones_still_count(self):
        for d in ({"state": "accepted", "detail": "x", "expires": "2027-06-01"},
                  {"state": "not_affected", "detail": "x", "justification": "code_not_present"}):
            self.assertIsNotNone(c.decision(E, [dict(d, id="CVE-2024-0001", package="openssl")], TODAY), d)


if __name__ == "__main__":
    unittest.main()
