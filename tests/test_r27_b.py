#!/usr/bin/env python3
"""A long chain of assignments must be followed to the end, quickly and without running out of memory,
and must give the same findings as a short one (vorwatch-coderules keeps large name sets in a compact form)."""
import os
import re
import subprocess
import sys
import tempfile
import unittest

TAINT = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "bin", "vorwatch-taint")


def scan(n, tail):
    """a1 = input, a2 = a1, ... an = a(n-1), then tail, where {a} is a1 and {z} is an"""
    code = "from flask import request\nimport os\ndef f():\n    a1 = request.args['q']\n"
    code += "".join("    a%d = a%d\n" % (i, i - 1) for i in range(2, n + 1))
    code += tail.format(a="a1", z="a%d" % n)
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "a.py"), "w") as f:
            f.write(code)
        r = subprocess.run([sys.executable, "-I", TAINT, d], capture_output=True, text=True, timeout=300)
    return r.returncode, [re.sub(r"^.*a\.py:\d+", "", row) for row in r.stdout.splitlines() if row[:4] in ("FIND", "ERR\t")]


class LongChain(unittest.TestCase):
    def test_very_long_chain_is_followed(self):
        code, rows = scan(20000, "    os.system({z})\n")
        self.assertEqual(code, 1, rows)
        self.assertEqual(len(rows), 1, rows)
        self.assertIn("request input reaches", rows[0])

    def test_long_and_short_chains_agree(self):
        for tail in ("    os.system({z})\n",
                     "    if {z} in ('x', 'y'):\n        os.system({a})\n",
                     "    if {a} in ('x', 'y'):\n        os.system({z})\n",
                     "    if {z} not in ('x', 'y'):\n        return\n    os.system({a})\n",
                     "    b = {z} + {a}\n    os.system(b)\n",
                     "    a1 = 'ls'\n    os.system({z})\n"):
            self.assertEqual(scan(10, tail), scan(300, tail), tail)


if __name__ == "__main__":
    unittest.main()
