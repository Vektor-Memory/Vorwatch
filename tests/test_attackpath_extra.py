"""A result from the extra tier (lower precision) is not used to build an attack path."""
import importlib.machinery
import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_loader = importlib.machinery.SourceFileLoader("attackpath", os.path.join(ROOT, "bin", "vorwatch-attackpath"))
_spec = importlib.util.spec_from_loader("attackpath", _loader)
attackpath = importlib.util.module_from_spec(_spec)
_loader.exec_module(attackpath)

LINE = "FIND\tcode\tHIGH\t/srv/app/index.js:3\tinput chooses a file path [file]\tw\tf"


class ExtraTier(unittest.TestCase):
    def test_default_result_is_a_way_in(self):
        self.assertEqual("entry", attackpath.parse(LINE)[0])
        self.assertEqual("entry", attackpath.parse(LINE + "\t-")[0])

    def test_extra_tier_result_is_not(self):
        self.assertIsNone(attackpath.parse(LINE + "\textra tier (lower precision)"))


if __name__ == "__main__":
    unittest.main()
