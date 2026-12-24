#!/usr/bin/env python3
"""a file that never closes a list must not loop, and one slow file must stop at the scan's time limit."""
import importlib.machinery
import importlib.util
import os
import signal
import sys
import time
import types
import unittest
from unittest import mock

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader("vwl_" + name[-6:], os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


class Limits(unittest.TestCase):
    def test_an_unclosed_parameter_list_ends(self):
        cflow = load("vorwatch-cflow")
        flow = cflow.Flow(cflow.Project(BIN))
        began = time.monotonic()
        try:
            flow.scan_file("x.c", "#define A(x) x\nvoid f(int a[, char *b) {\n  system(b);\n}\nint g(a > (b, int c\n{\n}\n")
        except Exception:
            pass
        self.assertLess(time.monotonic() - began, 10)

    @unittest.skipUnless(hasattr(signal, "setitimer"), "POSIX only")
    def test_a_slow_file_stops_at_the_limit(self):
        app = load("vorwatch-appscan")
        cache = app.FileCache("")
        said = []
        scan = types.SimpleNamespace(deadline=time.monotonic() + 1, out_of_time=said.append)
        with mock.patch.object(app, "work", lambda job: time.sleep(30)):
            began = time.monotonic()
            self.assertEqual(cache.one("k", ("rules", ()), scan), [])
        self.assertLess(time.monotonic() - began, 5)
        self.assertEqual(said, ["code"])
        self.assertIsNone(cache.get("k"))


if __name__ == "__main__":
    unittest.main()
