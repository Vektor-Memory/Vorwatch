"""r48-hang-01: one long flag-like argument in a traced command line held vorwatch-tracee for minutes"""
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
        quick("load('tracee').scrub('--pass' * 800)\nload('tracee').scrub('-' * 4000)")

    def test_still_hidden(self):
        out = quick("t = load('tracee')\nfor a in ('--password=Zq7vLm2x', 'x --db-secret Zq7vLm2x', '--my-token -- Zq7vLm2x',"
                    " '-apikey=Zq7vLm2x', '--password --token Zq7vLm2x'):\n    print(t.scrub('tool ' + a))")
        self.assertNotIn("Zq7vLm2x", out)
        self.assertEqual(out.count("[redacted]"), 5, out)


if __name__ == "__main__":
    unittest.main()
