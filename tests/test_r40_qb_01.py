#!/usr/bin/env python3
"""PHP: json_encode printed into an on* handler is reported also when the handler already holds a quote of the other
kind before it (onclick="go('a', <?= json_encode($n) ?>)"); full JSON_HEX flags and page text stay quiet. Made-up snippets."""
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



php = load("vorwatch-phpflow", "_r40qb01")
FLAWED = (
    "<button onclick=\"go('a', <?= json_encode($_GET['n']) ?>)\">x</button>\n",
    "<a onclick='go(\"x\", <?= json_encode($_GET[\"n\"]) ?>)'>x</a>\n",
)
SAFE = (
    "<button onclick=\"go('a', <?= json_encode($_GET['n'], JSON_HEX_TAG|JSON_HEX_AMP|JSON_HEX_APOS|JSON_HEX_QUOT) ?>)\">x</button>\n",
    "<button onclick=\"go('a')\">x</button><p><?= htmlspecialchars(json_encode($_GET['n'])) ?></p>\n",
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
