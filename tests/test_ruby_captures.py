#!/usr/bin/env python3
"""$1 after a match against input (Ruby) used to lose it. Made-up code, nothing is run."""
import os
import sys
import unittest
from importlib.machinery import SourceFileLoader

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
RB = SourceFileLoader("rb_captures", os.path.join(BIN, "vorwatch-rbflow")).load_module()


class Captured(unittest.TestCase):
    def rb(self, body):
        return sorted({f[1] for f in RB.scan_text(body)})

    def app(self, pattern):
        return ("class App\n  def call(env)\n    request = Rack::Request.new(env)\n    path = request.path_info\n    case path\n    when %s\n"
                "      asset($1)\n    end\n  end\n\n  def asset(name)\n    File.read(File.join(ROOT, name))\n  end\nend\n" % pattern)

    def test_case_when(self):
        self.assertEqual(self.rb(self.app("%r{^/assets/(.+)$}")), [12])

    def test_narrow_group_is_not_followed(self):
        self.assertEqual(self.rb(self.app("%r{^/assets/([\\w-]+)$}")), [])

    def test_if_match(self):
        self.assertEqual(self.rb("get '/x' do\n  if params[:p] =~ /a(.*)/\n    File.read($1)\n  end\nend\n"), [3])

    def test_fixed_subject(self):
        self.assertEqual(self.rb("get '/x' do\n  name = 'abc'\n  if name =~ /a(.*)/\n    File.read($1)\n  end\nend\n"), [])

if __name__ == "__main__":
    unittest.main()
