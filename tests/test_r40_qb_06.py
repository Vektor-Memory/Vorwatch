#!/usr/bin/env python3
"""PHP: an HTML escaper printed straight into script code is reported also when a quote of the other kind or a comment
earlier on the same line makes the quotes look unbalanced (var a = "it's"; var n = <?= htmlspecialchars($n) ?>;); in a
quoted string it is still left to the string check. Made-up snippets."""
import importlib.machinery
import importlib.util
import os
import sys
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "bin")


def load(name, tag):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + tag, os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


php = load("vorwatch-phpflow", "_r40qb06")
FLAWED = (
    "<script>var a = \"it's\"; var n = <?= htmlspecialchars($_GET['n'], ENT_QUOTES) ?>;</script>\n",
    "<script>var a = 1; /* don't */ var n = <?= htmlspecialchars($_GET['n'], ENT_QUOTES) ?>;</script>\n",
    "<?php\necho \"<script>var a = \\\"it's\\\"; var n = \" . htmlspecialchars($_GET['n'], ENT_QUOTES) . \";</script>\";\n",
)
SAFE = (
    "<script>var a = \"it's\"; var u = '<?= htmlspecialchars($_GET['n'], ENT_QUOTES) ?>';</script>\n",
    "<script>var u = \"don't <?= htmlspecialchars($_GET['n'], ENT_QUOTES) ?>\";</script>\n",
    "<script>var a = 1; // don't <?= htmlspecialchars($_GET['n'], ENT_QUOTES) ?>\n</script>\n",
)


class Test(unittest.TestCase):
    def test_flawed(self):
        for text in FLAWED:
            self.assertIn("xss", [r for r, _ in php.scan_text(text)], text)

    def test_safe(self):
        for text in SAFE:
            self.assertEqual(php.scan_text(text), [], text)


if __name__ == "__main__":
    unittest.main()
