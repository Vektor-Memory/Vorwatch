#!/usr/bin/env python3
"""qa-05: "detail": null was read as the reason "None" (and [] as "[]"), and a resolved verdict took a number as its
version; the dashboard refuses both. Synthetic decisions."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")

_l = importlib.machinery.SourceFileLoader("vwt_r40_qa_05", os.path.join(BIN, "vorwatch-triage"))
t = importlib.util.module_from_spec(importlib.util.spec_from_loader(_l.name, _l))
_l.exec_module(t)

WHAT = "input reaches a shell command [cmd]"


class Types(unittest.TestCase):
    def test_detail_must_be_text(self):
        for detail in (None, [], {}, 0, False, True, 5):
            d = {"id": "v0123456789a", "state": "false_positive", "detail": detail}
            self.assertIsNotNone(t.problem_with(d), detail)

    def test_version_must_be_text(self):
        for version in (1, True, ["1.0"], {"v": 1}):
            d = {"id": "v0123456789a", "state": "resolved", "detail": "fixed", "version": version}
            self.assertIsNotNone(t.problem_with(d), version)
        self.assertIsNone(t.problem_with({"id": "v0123456789a", "state": "resolved", "detail": "f", "version": "1.0"}))


if __name__ == "__main__":
    unittest.main()
