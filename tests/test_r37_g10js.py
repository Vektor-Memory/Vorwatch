"""Row G10, JavaScript and TypeScript: request input of more platforms reaching a sink, each with its safe twin.
The pairs in r37_js_cases.py were written before the changes; the first run found 29 of 40 and flagged one twin."""
import importlib.machinery
import importlib.util
import os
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


jf = load("vwr37js", os.path.join(HERE, "..", "bin", "vorwatch-jsflow"))
cases = load("vwr37cases", os.path.join(HERE, "r37_js_cases.py"))


def scan(name, code):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(code)
        return [(r, x) for r, x, _ in jf.check_flow(path, code) if not x.endswith("?")]


class G10(unittest.TestCase):
    def test_pairs(self):
        for name, (rule, file, flawed, safe) in cases.P.items():
            with self.subTest(name):
                self.assertIn(rule, [r for r, _ in scan(file, flawed)])
                self.assertEqual([], scan(file, safe))

    def test_hostile(self):
        for code in ("const resolvers = 1; Query" + " " * 20000 + "x\n" + "getHeader(a);\n" * 4000,
                     "getHeader(a);\n" * 4000 + "const o = {" + "...req.body, a: 1, " * 2000 + "};\n",
                     "import 'h3';\nDeno.Command; new Deno.Command('sh" + " " * 20000 + "', {});\n"):
            start = time.time()
            scan("a.js", code)
            self.assertLess(time.time() - start, 10)


if __name__ == "__main__":
    unittest.main()
