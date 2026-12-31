#!/usr/bin/env python3
"""scoreboard.py arguments: --help and unknown ones run nothing. main() is called with every first step of a run
replaced by a failure, so a regression cannot start containers or sudo from here."""
import contextlib
import importlib.machinery
import importlib.util
import io
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_l = importlib.machinery.SourceFileLoader("sb_args", os.path.join(ROOT, "parity", "scoreboard.py"))
sb = importlib.util.module_from_spec(importlib.util.spec_from_loader("sb_args", _l))
_l.exec_module(sb)


class Ran(Exception):
    pass


def ran(*a, **k):
    raise Ran()


def call(*args):
    saved = sys.argv, sb.check_rows, sb.parity_table
    out, err = io.StringIO(), io.StringIO()
    sys.argv, sb.check_rows, sb.parity_table = ["scoreboard.py", *args], ran, ran
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            return sb.main(), out.getvalue(), err.getvalue()
    finally:
        sys.argv, sb.check_rows, sb.parity_table = saved


class Args(unittest.TestCase):
    def test_help(self):
        for flag in ("--help", "-h"):
            rc, out, _ = call(flag)
            self.assertEqual(rc, 0)
            self.assertIn("usage:", out)

    def test_unknown_is_refused(self):
        for args in (["--hepl"], ["x"], [""], ["--only"], ["--only", "--help"], ["--only=1"],
                     ["--write-doc", "x"], ["--only", "1", "x"], ["--help", "x"]):
            rc, _, err = call(*args)
            self.assertEqual(rc, 2, args)
            self.assertIn("usage:", err)

    def test_known_flags_still_run(self):
        for args in ([], ["--only", "1,2"], ["--write-doc"]):
            with self.assertRaises(Ran, msg=args):
                # --write-doc opens the file before asking for the table, so it is not opened here
                sb.open = ran
                try:
                    call(*args)
                finally:
                    del sb.open


if __name__ == "__main__":
    unittest.main()
