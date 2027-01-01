"""r48-hang-05: a Java file of blank lines held the Java call graph for half a minute"""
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
        src = open(os.path.join(BIN, "vorwatch-callgraph-java"), encoding="utf-8").read()
        found = re.findall(r're\.(?:search|findall)\(r"(\(\?m\)\^[^"]*(?:package|import)[^"]*)", text\)', src)
        self.assertEqual(len(found), 4)
        quick("for p in %r:\n    re.findall(p, chr(10) * 50000)" % found)
        java = "\n\n  package a.b;\n\nimport c.D;\nimport e.*;\n\timport static f.G.h;\nimport static i.J.*;\n"
        self.assertEqual([re.findall(p, java) for p in found], [["a.b"], ["e"], [("f.G", "h")], ["i.J"]])


if __name__ == "__main__":
    unittest.main()
