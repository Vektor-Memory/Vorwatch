#!/usr/bin/env python3
"""PHP: json_encode printed into an onclick attribute without the JSON_HEX flags is not read as a sanitiser (the
browser turns &#34; and &#39; in the value back into quotes before the handler runs); htmlspecialchars(json_encode())
there, the full flags, a <script> and a JSON reply stay quiet. Made-up snippets."""
import importlib.machinery
import importlib.util
import os
import sys
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_r39pb03", os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


php = load("vorwatch-phpflow")
FLAWED = (
    "<a onclick='go(<?= json_encode($_GET[\"n\"]) ?>)'>x</a>\n",
    "<button onclick=\"go(<?php echo json_encode($_GET['n']); ?>)\">x</button>\n",
)
SAFE = (
    "<a onclick=\"go(<?= htmlspecialchars(json_encode($_GET['n'])) ?>)\">x</a>\n",
    "<a onclick=\"go(<?= json_encode($_GET['n'], JSON_HEX_QUOT | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_TAG) ?>)\">x</a>\n",
    "<script>var n = <?= json_encode($_GET['n']) ?>;</script>\n",
    "<?php\nheader('Content-Type: application/json');\necho json_encode($_GET['n']);\n",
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
