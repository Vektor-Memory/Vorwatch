"""r48-hang-02: "import" and a run of spaces in a script held vorwatch-taint for over a minute"""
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
        quick("import tempfile\nd = tempfile.mkdtemp()\nopen(os.path.join(d, 'a.js'), 'w').write(('import' + ' ' * 3000) * 16)\n"
              "import subprocess\nsubprocess.run([sys.executable, os.path.join(B, 'vorwatch-taint'), d], capture_output=True, timeout=6)")

    def test_same_imports(self):
        src = open(os.path.join(BIN, "vorwatch-taint"), encoding="utf-8").read()
        line = next(x for x in src.split("\n") if "re.finditer(" in x and "bimport" in x)
        rx = re.compile(line.split('finditer(r"')[1].split('" % ID')[0].replace("%s", r"[A-Za-z_$][\w$]*"))
        for text, want in (("import a from './m'", ("a", None)), ("import * as a from './m'", ("a", None)),
                           ("import a, {b, c} from './m'", ("a", "{b, c}")), ("import {b}from'./m'", (None, "{b}")),
                           ("import a , \n {b}\nfrom './m'", ("a", "{b}"))):
            self.assertEqual(rx.search(text).groups()[:2], want, text)


if __name__ == "__main__":
    unittest.main()
