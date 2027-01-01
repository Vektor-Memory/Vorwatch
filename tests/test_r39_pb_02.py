#!/usr/bin/env python3
"""PHP: an HTML escaper printed straight into script code or into a `template` changes nothing that matters there and
is not read as a sanitiser; the same escaper in a quoted JavaScript string with ENT_QUOTES, in page text or wrapped in
json_encode stays quiet. Made-up snippets."""
import importlib.machinery
import importlib.util
import os
import sys
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_r39pb02", os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


php = load("vorwatch-phpflow")
FLAWED = (
    "<script>var n = <?= htmlspecialchars($_GET['n'], ENT_QUOTES) ?>;</script>\n",
    "<?php\necho \"<script>var n = \" . htmlspecialchars($_GET['n']) . \";</script>\";\n",
    "<script>var q = `<?= htmlspecialchars($_GET['q'], ENT_QUOTES) ?>`;</script>\n",
)
SAFE = (
    "<script>var n = <?= json_encode(htmlspecialchars($_GET['n'])) ?>;</script>\n",
    "<script>var u = \"<?= htmlspecialchars($_GET['n'], ENT_QUOTES) ?>\";</script>\n",
    "<?php\necho \"<script>var u = '\" . htmlspecialchars($_GET['n'], ENT_QUOTES) . \"';</script>\";\n",
    "<script>var a = 1;</script>\n<p><?= htmlspecialchars($_GET['n']) ?></p>\n",
    "<?php\necho '<p>' . htmlspecialchars($_GET['n']) . '</p>';\n",
    "<script>var n = <?= (int) $_GET['n'] ?>;</script>\n",
)


class Test(unittest.TestCase):
    def test_flawed(self):
        for text in FLAWED:
            self.assertIn("xss", [r for r, _ in php.scan_text(text)], text)

    def test_safe_twins(self):
        for text in SAFE:
            self.assertEqual(php.scan_text(text), [], text)


if __name__ == "__main__":
    unittest.main()
