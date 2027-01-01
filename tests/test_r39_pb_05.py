#!/usr/bin/env python3
"""PHP: preg_quote without the pattern's delimiter is still reported for a parameter or request input, and stays quiet
when the quoted value is one the program wrote itself. Made-up snippets."""
import importlib.machinery
import importlib.util
import os
import sys
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_r39pb05", os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


php = load("vorwatch-phpflow")
FLAWED = (
    "<?php\nfunction fill($name, $v, $q) {\n    return preg_replace('/:' . preg_quote($name) . '\\b/', $v, $q);\n}\n",
    "<?php\n$name = $_GET['k'];\necho preg_replace('/:' . preg_quote($name) . '\\b/', 'x', 'y');\n",
)
SAFE = (
    "<?php\nfunction fill($v, $q) {\n    $name = 'id';\n    return preg_replace('/:' . preg_quote($name) . '\\b/', $v, $q);\n}\n",
    "<?php\nfunction fill($v, $q) {\n    $sep = PATH_SEPARATOR;\n    return preg_replace('/' . preg_quote($sep) . '+/', $v, $q);\n}\n",
)


class Test(unittest.TestCase):
    def test_flawed(self):
        for text in FLAWED:
            self.assertIn("code-maybe", [r for r, _ in php.scan_text(text)], text)

    def test_fixed_values_quiet(self):
        for text in SAFE:
            self.assertEqual(php.scan_text(text), [], text)


if __name__ == "__main__":
    unittest.main()
