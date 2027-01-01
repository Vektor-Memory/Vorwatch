#!/usr/bin/env python3
"""A failed lookup is said in words, not as a raw <urlopen error ...>. Synthetic, offline."""
import importlib.machinery
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.error

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_r48", os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


class T(unittest.TestCase):
    def test_words(self):
        e = urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))
        for got in (load("vorwatch-libscan").why_failed(e), load("vorwatch-eolscan").why(e), load("vorwatch-cloud").why_failed(e)):
            self.assertEqual(got, "no connection: Connection refused")


if __name__ == "__main__":
    unittest.main()
