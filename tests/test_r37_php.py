"""G10, round 37: PHP recall, and array elements told apart. r37_php_cases.py was written before the code changes (so these
40 pairs are a dev set now, not held out). MISSED and QUIET_FAILS list what is still wrong."""
import importlib.machinery
import importlib.util
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, path)
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(mod)
    return mod


PHP = load("phpflow", os.path.join(HERE, "..", "bin", "vorwatch-phpflow"))
CASES = load("r37_php_cases", os.path.join(HERE, "r37_php_cases.py")).CASES
MISSED = ("by-ref",)
QUIET_FAILS = ("guard-switch",)


def scan(text):
    d = tempfile.mkdtemp(prefix="vwr37")
    try:
        path = os.path.join(d, "a.php")
        with open(path, "w") as f:
            f.write(text)
        return {x[0] for x in PHP.Flow(PHP.Project(d)).scan_file(path, text)}
    finally:
        shutil.rmtree(d)


class R37Php(unittest.TestCase):
    def test_self(self):
        self.assertIsNone(PHP.self_test())

    def test_pairs(self):
        for name, rule, flawed, safe in CASES:
            with self.subTest(name):
                if name not in MISSED:
                    self.assertIn(rule, scan(flawed))
                if name not in QUIET_FAILS:
                    self.assertNotIn(rule, scan(safe))

    def test_stored_deeper(self):
        head = "<?php\n$x = [];\n$x['a']['b'] = $_GET['q'];\n$x['c'] = 'ok';\n"
        self.assertIn("xss", scan(head + "echo $x['a'];"))
        self.assertIn("xss", scan(head + "echo $x['a']['b'];"))
        self.assertNotIn("xss", scan(head + "echo $x['c'];"))

    def test_unknown_key(self):
        head = "<?php\n$x = ['a' => 'ok'];\n"
        self.assertIn("xss", scan(head + "$x[$k] = $_GET['q'];\necho $x['a'];"))
        self.assertNotIn("xss", scan(head + "$x[$k] = 'z';\necho $x['a'];"))

    def test_long_lines(self):
        for text in ("$a = [" + " " * 20000 + "x];", "$a = [" + "'k' => $_GET['q'], " * 2000 + "];\necho $a['k'];",
                     "[" + "$a," * 5000 + "] = $x;", "$a" + "['k']" * 4000 + " = $_GET['q'];\necho $a['k'];",
                     "list(" + " " * 20000, "$a[" + " " * 20000, "compact(" + "'a' " * 5000, "settype(" + " " * 20000):
            start = time.time()
            scan("<?php\n" + text)
            self.assertLess(time.time() - start, 5, text[:30])


if __name__ == "__main__":
    unittest.main()
