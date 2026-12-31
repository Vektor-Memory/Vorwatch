#!/usr/bin/env python3
"""PHP: a statement with many ') ' at its top level (crafted or generated source) is cut in linear time: the foreach
heads are found once, not again from the statement's start at each ')'. Made-up snippet."""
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


import time

php = load("vorwatch-phpflow", "_r40qb05")


class Test(unittest.TestCase):
    def test_linear(self):
        text = "<?php\n$q = " + "match($a) + " * 30000 + "1;\nmysql_query($q);\n"
        t = time.time()
        php.scan_text(text)
        self.assertLess(time.time() - t, 3)

    def test_foreach_head_still_cut(self):
        text = "<?php\nforeach ($_GET as $k => $v) echo $v;\n"
        self.assertIn("xss", [r for r, _ in php.scan_text(text)])
        text = "<?php\nif ($a) foreach ($_GET['list'] as $v) mysql_query(\"select $v\");\n"
        self.assertTrue(php.scan_text(text))


if __name__ == "__main__":
    unittest.main()
