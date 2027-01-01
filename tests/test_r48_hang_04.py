"""r48-hang-04: a go.mod of blank lines held the Go call graph for minutes"""
import importlib.machinery
import importlib.util
import os
import re
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
sys.path.insert(0, BIN)


def quick(code):
    """run the code against the helpers in a child, so a hang fails instead of holding the suite"""
    head = "import importlib.machinery as m, importlib.util as u, sys, re, os\nsys.dont_write_bytecode = True\n" \
           "B = sys.argv[1]\nsys.path.insert(0, B)\n" \
           "def load(n):\n    l = m.SourceFileLoader('t_' + n.replace('-', '_'), os.path.join(B, 'vorwatch-' + n))\n" \
           "    mod = u.module_from_spec(u.spec_from_loader(l.name, l))\n    sys.modules[l.name] = mod\n    l.exec_module(mod)\n    return mod\n"
    p = subprocess.run([sys.executable, "-c", head + code, BIN], capture_output=True, text=True, timeout=8)
    if p.returncode:
        raise AssertionError(p.stderr)
    return p.stdout


class T(unittest.TestCase):
    def test_quick_and_same(self):
        src = open(os.path.join(BIN, "vorwatch-callgraph-more"), encoding="utf-8").read()
        found = [x for x in src.split("\n") if 're.findall(r"(?m)^' in x and ("require" in x or "replace" in x)]
        self.assertEqual(len(found), 2)
        a, b = [x.split('re.findall(r"', 1)[1].split('", text)')[0].replace('\\"', '"') for x in found]
        quick("for p in (%r, %r):\n    re.findall(p, chr(10) * 50000)" % (a, b))
        mod = "module x\n\nrequire a.io/b v1.2.3\nrequire (\n\n\tc.io/d v0.1.0\n)\nreplace a.io/b => ../b\n"
        self.assertEqual(re.findall(a, mod), [("a.io/b", "v1.2.3"), ("c.io/d", "v0.1.0")])
        self.assertEqual(re.findall(b, mod), [("a.io/b", "../b", "")])


if __name__ == "__main__":
    unittest.main()
