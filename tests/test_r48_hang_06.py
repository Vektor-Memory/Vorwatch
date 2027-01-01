"""r48-hang-06: a C++ file of blank lines held the C index for seconds"""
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
        src = open(os.path.join(BIN, "vorwatch-cflow"), encoding="utf-8").read()
        p = re.search(r're\.findall\(r"(\^[^"]*namespace[^"]*)", text, re\.M\)', src).group(1)
        quick("re.findall(%r, chr(10) * 100000, re.M)" % p)
        self.assertEqual(re.findall(p, "\n\nnamespace a {\n  namespace b {\n", re.M), ["a", "b"])


if __name__ == "__main__":
    unittest.main()
