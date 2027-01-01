"""Review of e59145e (PHP and Ruby flow rules): fixed code that the new rules flagged in the default tier, each with a
vulnerable twin that stays flagged. Synthetic cases. python3 tests/test_r35_pd.py"""
import importlib.machinery
import importlib.util
import os
import sys
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")


def _load(name, mod):
    loader = importlib.machinery.SourceFileLoader(mod, os.path.join(BIN, name))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(mod, loader))
    loader.exec_module(m)
    return m


php = _load("vorwatch-phpflow", "vwphp_r35pd")
rb = _load("vorwatch-rbflow", "vwrb_r35pd")
H = "<?php\n"


def p(text):
    return {r for r, _ in php.scan_text(H + text) if not r.endswith("-maybe")}


def r(text):
    return {f[0] for f in rb.scan_text(text) if not f[0].endswith("-maybe")}


ESC = "$n = mysqli_real_escape_string($conn, $_GET['n']);\n"
# name: (rule, vulnerable, fixed)
PAIRS = {
    "array_reduce hands the carry first": ("xss",
        "$s = array_reduce($_GET['n'], function ($c, $i) { echo $i; return $c; }, '');\n",
        "$s = array_reduce($_GET['n'], function ($c, $i) { echo '<li>' . $c . '</li>'; return $c + 1; }, 0);\n"),
    "second closure on a line over a fixed list": ("xss",
        "$a = array_map(function ($x) { return 1; }, [1]); $b = array_map(function ($y) { echo $y; }, $_GET['a']);\n",
        "$a = array_map(function ($x) { return 1; }, $_GET['a']); $b = array_map(function ($y) { echo $y; }, [3, 4]);\n"),
    "escaped value checked to be digits": ("sql",
        ESC + "$db->query('SELECT * FROM t WHERE id = ' . $n);\n",
        ESC + "if (ctype_digit($n)) { $db->query('SELECT * FROM t WHERE id = ' . $n); }\n"),
    "escaped value checked against a list": ("sql",
        ESC + "$db->query('SELECT * FROM t ORDER BY ' . $n);\n",
        ESC + "if (!in_array($n, ['a', 'b'], true)) exit;\n$db->query('SELECT * FROM t ORDER BY ' . $n);\n"),
    "a backslash written as \\\\ before a quote": ("sql",
        ESC + "mysqli_query($conn, \"SELECT * FROM u WHERE a = 'it\\\\'s' AND id = $n\");\n",
        ESC + "mysqli_query($conn, \"SELECT * FROM u WHERE a = 'it\\\\'s' AND name = '$n'\");\n"),
}


class R35Pd(unittest.TestCase):
    def test_pairs(self):
        for name, (rule, bad, good) in PAIRS.items():
            with self.subTest(name):
                self.assertIn(rule, p(bad), "missed")
                self.assertNotIn(rule, p(good), "fixed code flagged in the default tier")

    def test_ruby_subject_given_another_value(self):
        bad = "get '/x' do\n  if params[:p] =~ /a(.*)/\n    File.read($1)\n  end\nend\n"
        good = "get '/x' do\n  name = 'abc'\n  if name =~ /a(.*)/\n    name = params[:x]\n    File.read(File.join('/srv', $1))\n  end\nend\n"
        self.assertIn("file", r(bad))
        self.assertNotIn("file", r(good))


if __name__ == "__main__":
    unittest.main()
