#!/usr/bin/env python3
"""qa-01: the upward scan for a parameter list ran to the top of the file for every function, so 6000 lines of
") => {}" took about half a minute (quadratic). Synthetic code."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")

import time
_l = importlib.machinery.SourceFileLoader("vwt_r40_qa_01", os.path.join(BIN, "vorwatch-triage"))
t = importlib.util.module_from_spec(importlib.util.spec_from_loader(_l.name, _l))
_l.exec_module(t)

WHAT = "input reaches a shell command [cmd]"


class Speed(unittest.TestCase):
    def test_unclosed_parentheses_above_many_functions(self):
        text = ") => {}\n" * 6000
        start = time.time()
        t._brace_functions(text, text.split("\n"))
        self.assertLess(time.time() - start, 5)

    def test_annotation_with_unclosed_parenthesis_lines(self):
        text = (")\n" * 20 + "f() {}\n") * 400
        start = time.time()
        t._brace_functions(text, text.split("\n"))
        self.assertLess(time.time() - start, 5)


if __name__ == "__main__":
    unittest.main()
