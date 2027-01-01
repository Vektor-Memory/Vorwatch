"""Java recall pairs (parity G10), round 37: see r37_java_cases.py. Each flawed case is found, its safe twin is quiet.
python tests/test_r37_java.py"""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from r37_java_cases import CASES, ctl  # noqa: E402

loader = importlib.machinery.SourceFileLoader("vwjavaflow37", os.path.join(HERE, "..", "bin", "vorwatch-javaflow"))
jf = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwjavaflow37", loader))
loader.exec_module(jf)


def scan(src):
    files = src if isinstance(src, dict) else {"A.java": src}
    with tempfile.TemporaryDirectory(prefix="vwr37") as d:
        for k, v in files.items():
            with open(os.path.join(d, k), "w", encoding="utf-8") as f:
                f.write(v)
        project, out = jf.Project(d), set()
        for k in files:
            got = jf.scan_file(os.path.join(d, k), d, project=project)
            assert got is not None, k
            out |= {r for r, _, _ in got}
        return out


# safe, and flagged on purpose: File.getName() keeps "..", so it does not make a path safe
QUIET_FAILS = {"servlet-path-realpath"}


class Pairs(unittest.TestCase):
    def test_pairs(self):
        for name, rule, bad, good in CASES:
            with self.subTest(name):
                self.assertIn(rule, scan(bad))
                if name not in QUIET_FAILS:
                    self.assertNotIn(rule, scan(good))

    def test_hostile_annotations_are_quick(self):
        many = '@GetMapping(value = {%s}, produces = "text/html")\n public String b(String q) { return q; }' % ",".join(['"/a"'] * 20000)
        start = time.monotonic()
        scan(ctl(many + "\n" + "@Deprecated(since = \"1\")\n" * 5000 + " void c() {}"))
        self.assertLess(time.monotonic() - start, 10)


if __name__ == "__main__":
    unittest.main()
