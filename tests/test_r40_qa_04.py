#!/usr/bin/env python3
"""qa-04: expires "20261201" (no dashes) passed date.fromisoformat, then the text comparison with today read it as
later than any day of that year, so an expired verdict kept setting the finding aside. Synthetic decisions."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")

import datetime
_l = importlib.machinery.SourceFileLoader("vwt_r40_qa_04", os.path.join(BIN, "vorwatch-triage"))
t = importlib.util.module_from_spec(importlib.util.spec_from_loader(_l.name, _l))
_l.exec_module(t)

WHAT = "input reaches a shell command [cmd]"


class Expires(unittest.TestCase):
    def test_forms_without_dashes_are_refused(self):
        past = datetime.date.today() - datetime.timedelta(days=10)
        for when in (past.strftime("%Y%m%d"), past.strftime("%GW%V"), past.strftime("%G-W%V-%u")):
            for state in ("accepted", "false_positive"):
                d = {"id": "v0123456789a", "state": state, "detail": "checked", "expires": when}
                self.assertIn("YYYY-MM-DD", t.problem_with(d) or "", (state, when))

    def test_dashed_date_still_works(self):
        soon = (datetime.date.today() + datetime.timedelta(days=30)).isoformat()
        self.assertIsNone(t.problem_with({"id": "v0123456789a", "state": "accepted", "detail": "x", "expires": soon}))


if __name__ == "__main__":
    unittest.main()
