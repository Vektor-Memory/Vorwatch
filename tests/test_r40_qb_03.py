#!/usr/bin/env python3
"""PHP: json_encode joined to a PHP string that opens an on* handler (echo '<a onclick="go(' . json_encode($n) . ')">')
is reported as when it is printed with <?= ?>; the same with the JSON_HEX flags, after the handler closed, or into a
<script> stays quiet. Made-up snippets."""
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


php = load("vorwatch-phpflow", "_r40qb03")
FLAWED = (
    "<?php\necho '<a onclick=\"go(' . json_encode($_GET['n']) . ')\">x</a>';\n",
    "<?php\necho \"<a onclick=\\\"go(\" . json_encode($_GET['n']) . \")\\\">x</a>\";\n",
)
SAFE = (
    "<?php\necho \"<button onclick='go(\" . json_encode($_GET['n'], JSON_HEX_APOS|JSON_HEX_AMP) . \")'>x</button>\";\n",
    "<?php\necho '<a onclick=\"go()\">x</a><p>' . htmlspecialchars(json_encode($_GET['n'])) . '</p>';\n",
    "<?php\necho '<a data-onclick=\"go(' . htmlspecialchars(json_encode($_GET['n'])) . ')\">x</a>';\n",
    "<?php\necho '<script>var n = ' . json_encode($_GET['n'], JSON_HEX_TAG) . ';</script>';\n",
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
