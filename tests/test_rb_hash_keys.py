"""Ruby hash keys: user input stored under a key, fixed keys stay quiet."""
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

    def test_positive_stored_key_passed_direct(self):
        self.assertIn("command", scan("    h = {a: 1}\n    h[:b] = params[:h]\n    system(h[:b])"))

    def test_positive_fetch_of_stored_key(self):
        self.assertIn("command", scan("    h = {a: 'ls'}\n    h[:b] = params[:h]\n    system(h.fetch(:b))"))

    def test_positive_computed_key_stored_then_fixed_key_read(self):
        self.assertIn("command", scan("    h = {a: 'ls'}\n    k = params[:k]\n    h[k] = params[:h]\n    system(h[:a])"))

    def test_safe_fixed_key_untouched_by_store(self):
        self.assertEqual(scan("    h = {a: 'ls'}\n    h[:b] = params[:h]\n    system(h[:a])"), [])

    def test_safe_fixed_key_literal_only(self):
        self.assertEqual(scan("    h = {a: 'ls'}\n    system(h[:a])"), [])


if __name__ == "__main__":
    unittest.main(verbosity=1)
