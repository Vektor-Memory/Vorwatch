#!/usr/bin/env python3
"""The Swift closure pattern finds closures and does not backtrack for ever on a crafted line. Made-up code."""
import importlib.machinery, importlib.util, os, sys, time, unittest
sys.dont_write_bytecode = True
_p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-swiftflow")
_l = importlib.machinery.SourceFileLoader("swift_closure", _p)
S = importlib.util.module_from_spec(importlib.util.spec_from_loader(_l.name, _l))
_l.exec_module(S)


class Closure(unittest.TestCase):
    def test_parameters(self):
        for params in ("a: String", "a: String, b: [Int]", "a:Req.Body?,b : Int , "):
            m = S.CLOSURE.search("    let f = { (%s) -> String in a }\n" % params)
            self.assertEqual(m.group(3).strip(), params.strip())

    def test_crafted_lines_end_quickly(self):
        for line in ("let\t_={(0:" + ".00:" * 40, "let\t_={(0:." + "\t0:." * 40, "let _={(a:b" + " " * 3000 + "!"):
            start = time.time()
            self.assertIsNone(S.CLOSURE.search(line))
            self.assertLess(time.time() - start, 2)


if __name__ == "__main__":
    unittest.main()
