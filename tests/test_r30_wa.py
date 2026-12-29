"""vorwatch-jsflow slow-expression check: a crafted file must not make the check itself slow, and verdicts stay the same.
python tests/test_r30_wa.py"""
import importlib.machinery
import importlib.util
import os
import sys
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
_l = importlib.machinery.SourceFileLoader("jsflow_r30_wa", os.path.join(BIN, "vorwatch-jsflow"))
jf = importlib.util.module_from_spec(importlib.util.spec_from_loader("jsflow_r30_wa", _l))
_l.exec_module(jf)

# a class of 99 separate characters, repeated 112 times: many positions with many ranges each, little automaton work
CLASS = "".join(chr(c) for c in range(0x100, 0x100 + 198, 2))
LINE = "r = /^[%s]{0,}(?:[%s]{16}){7}/;\n" % (CLASS, CLASS)


class Slow(unittest.TestCase):
    def test_many_wide_classes_stay_quick(self):
        text = LINE * 600                 # 0.17.0 base: about 55 s; whole file of 2550 lines: about 230 s
        start = time.perf_counter()
        list(jf.check_file("a.js", text))
        self.assertLess(time.perf_counter() - start, 10)

    def test_verdicts_unchanged(self):
        for src, flags, want in (("(a+)+$", "", "exponential"), ("(a|a)*$", "", "exponential"),
                                 (r"(\w+\s?)*$", "", "exponential"), (r"\s+$", "", "polynomial"),
                                 ("(a|A)+$", "i", "exponential"), ("(a|A)+$", "", "polynomial"),
                                 ("^([a-z]|[A-Z])+$", "i", "exponential"), ("^([a-z]|[A-Z])+$", "", None),
                                 ("^[a-z0-9_-]+$", "", None), (r"\d+", "g", None), (r"^\d+\.\d+$", "", None),
                                 ("^(a|B)+$", "i", None)):
            with self.subTest(src=src, flags=flags):
                self.assertEqual(jf.slow_regex(src, flags), want)


if __name__ == "__main__":
    unittest.main()
