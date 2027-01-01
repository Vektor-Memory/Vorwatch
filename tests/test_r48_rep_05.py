#!/usr/bin/env python3
"""A large code folder that is partly analysed names the setting to raise. Synthetic, offline."""
import importlib.machinery
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_r48", os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


class T(unittest.TestCase):
    def test_setting_named_and_read(self):
        a = load("vorwatch-appscan")
        self.assertIn("VORWATCH_FLOW_MAX_FILES", a.raise_hint("calls not followed: go, the project is too large to list in full"))
        self.assertIn("VORWATCH_TAINT_SECONDS", a.raise_hint("Python: 3 of 9 files skipped at the time or file limit"))
        os.environ["VORWATCH_FLOW_MAX_FILES"] = "9000"
        self.addCleanup(os.environ.pop, "VORWATCH_FLOW_MAX_FILES", None)
        self.assertEqual(load("vorwatch-flowcore").MAX_FILES, 9000)
        self.assertEqual(load("vorwatch-jsflow").MAX_INDEXED, 9000)


if __name__ == "__main__":
    unittest.main()
