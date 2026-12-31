#!/usr/bin/env python3
"""PHP: HTML attribute names are read in any case: an escaper or json_encode printed into ONCLICK="..." or onMouseOver is
reported as in onclick. Made-up snippets."""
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


php = load("vorwatch-phpflow", "_r40qb02")
FLAWED = (
    "<a ONCLICK=\"go('<?= htmlspecialchars($_GET['n'], ENT_QUOTES) ?>')\">x</a>\n",
    "<a onMouseOver=\"go('<?= htmlspecialchars($_GET['n'], ENT_QUOTES) ?>')\">x</a>\n",
    "<a ONCLICK='go(<?= json_encode($_GET[\"n\"]) ?>)'>x</a>\n",
    "<a onclick=\"go(<?PHP echo json_encode($_GET['n']); ?>)\">x</a>\n",
)
SAFE = (
    "<a ONCLICK=\"go()\">x</a><p><?= htmlspecialchars($_GET['n']) ?></p>\n",
    "<a TITLE=\"<?= htmlspecialchars($_GET['n']) ?>\">x</a>\n",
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
