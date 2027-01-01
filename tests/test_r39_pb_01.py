#!/usr/bin/env python3
"""PHP: an HTML escaper printed into a JavaScript string is still flagged when the <script> opened more than 600
characters before it or is written in capitals; an attribute of the <script> tag itself and text after </SCRIPT> are
not script strings. Made-up snippets."""
import importlib.machinery
import importlib.util
import os
import sys
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_r39pb01", os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


php = load("vorwatch-phpflow")
LONG = "<script>\n" + "var a = 1;\n" * 80 + "var q = '<?= htmlentities($_GET['q']) ?>';\n</script>\n"
UPPER = "<SCRIPT>var q = '<?= htmlentities($_GET['q']) ?>';</SCRIPT>\n"
TAG = "<script data-user=\"<?= htmlspecialchars($_GET['u']) ?>\">var a = 1;</script>\n"
AFTER = "<script>var a = 1;</SCRIPT>\n<p>'<?= htmlentities($_GET['q']) ?>'</p>\n"


class Test(unittest.TestCase):
    def test_long_script(self):
        self.assertIn("xss", [r for r, _ in php.scan_text(LONG)])

    def test_upper_script(self):
        self.assertIn("xss", [r for r, _ in php.scan_text(UPPER)])

    def test_tag_attribute_quiet(self):
        self.assertEqual(php.scan_text(TAG), [])

    def test_after_upper_close_quiet(self):
        self.assertEqual(php.scan_text(AFTER), [])


if __name__ == "__main__":
    unittest.main()
