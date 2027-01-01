#!/usr/bin/env python3
"""Round 36 review: the Swift closure body does not backtrack cubically on a long run of spaces. Made-up code."""
import importlib.machinery, importlib.util, os, sys, time, unittest
sys.dont_write_bytecode = True
_p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-swiftflow")
_l = importlib.machinery.SourceFileLoader("swift_closure_r36", _p)
S = importlib.util.module_from_spec(importlib.util.spec_from_loader(_l.name, _l))
_l.exec_module(S)


class ClosureBody(unittest.TestCase):
    def test_spaces_after_in_end_quickly(self):
        # d83f0f6: 2000 spaces took 2.3 s, 4000 took 25 s (cubic in the run of spaces)
        for line in ("let f = { (u: String) in " + " " * 20000 + "x",
                     "let f = { (u: String) in " + "a " * 20000,
                     "let f = { (u: String) in" + " \t" * 20000 + "}"):
            start = time.time()
            S.CLOSURE.search(line)
            self.assertLess(time.time() - start, 1)

    def test_bodies_still_read(self):
        for line, body in (("let f = { (u: String) in run(u) }", "run(u)"),
                           ("  var g = { (a: Int, b: String) -> String in a + b   }  ", "a + b"),
                           ("let h = { (x: T) in   y }", "y")):
            self.assertEqual(S.CLOSURE.search(line).group(4), body)


if __name__ == "__main__":
    unittest.main()
