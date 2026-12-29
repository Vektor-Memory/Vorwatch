"""Ruby: html_safe on an interpolated string with markup; the string is the receiver."""
import os
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
HEAD = "class C < ApplicationController\n  def show\n"
TAIL = "\n  end\nend\n"


def scan(body):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "c.rb")
        with open(path, "w", encoding="utf-8") as f:
            f.write(HEAD + body + TAIL)
        out = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-rbflow"), path],
                             capture_output=True, text=True, timeout=60)
        return [line.split("\t")[1] for line in out.stdout.splitlines() if "\t" in line]


class RubyHashKeys(unittest.TestCase):
    def test_positive_stored_key_read_back_in_command(self):
        self.assertIn("command", scan("    h = {a: 1}\n    h[:b] = params[:h]\n    system(\"x #{h[:b]}\")"))

class RubyHtmlSafe(unittest.TestCase):
    def test_vulnerable_markup_around_input(self):
        self.assertIn("xss", scan('    x = "<b>#{params[:n]}</b>".html_safe'))

    def test_vulnerable_spaces_and_inner_quotes(self):
        self.assertIn("xss", scan('    x = "a #{t "k"} <i class=x> #{params[:n]} </i>".html_safe'))

    def test_vulnerable_single_argument(self):
        self.assertIn("xss", scan('    render html: "<p> hi #{params[:n]}</p>".html_safe'))

    def test_safe_fixed_string(self):
        self.assertEqual(scan('    x = "a b".html_safe'), [])

    def test_safe_escaped_input(self):
        self.assertEqual(scan('    x = "<b>#{h params[:n]}</b>".html_safe'), [])

    def test_safe_input_in_another_argument(self):
        self.assertEqual(scan('    log params[:n], "<b> x </b>".html_safe'), [])


if __name__ == "__main__":
    unittest.main(verbosity=1)
