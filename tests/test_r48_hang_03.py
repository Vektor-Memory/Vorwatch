"""r48-hang-03: "import" and 4,000 spaces in a JavaScript file held the data flow check for a minute"""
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
    def test_quick(self):
        quick("j = load('jsflow')\nfor rx in (j.IMPORT, j.BOUND_ES):\n    list(rx.finditer('import' + ' ' * 20000 + 'x'))")

    def test_same_imports(self):
        out = quick("j = load('jsflow')\nfor t in (\"import a from 'p'\", \"import  {b as c}  from  'p'\", \"import d, {e}\\nfrom 'p'\"):\n"
                    "    print(j.IMPORT.search(t).group('what'), '|', j.BOUND_ES.search(t).group(1), sep='')")
        self.assertEqual(out.split("\n")[:3], ["a|a", "{b as c}|{b as c}", "d, {e}|d, {e}"])


if __name__ == "__main__":
    unittest.main()
