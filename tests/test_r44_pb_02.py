#!/usr/bin/env python3
"""r44 pb-02: what vorwatch-libscan could not read must fail the CI gate as incomplete, not pass as clean.
A project with only a binary bun.lockb, or a cpanfile.snapshot entry with no version, read as clean in vorwatch ci."""
import contextlib
import importlib.machinery
import importlib.util
import io
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_pb02", os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


L = load("vorwatch-libscan")
CI = load("vorwatch-ci")


def gaps(name, data):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, name)
        with open(path, "wb") as f:
            f.write(data)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            L.parse_file(path)
    return [l for l in out.getvalue().split("\n") if l.startswith(("GAP\t", "ERR\t"))]


class UnreadIsIncomplete(unittest.TestCase):
    def check(self, name, data):
        said = gaps(name, data)
        self.assertTrue(said, name)
        out, _ = CI.lib_gaps("\n".join(said + ["OK\tlibs"]), "")
        self.assertTrue(any(l.startswith("ERR\t") for l in out.split("\n")), out)

    def test_binary_bun_lockfile(self):
        self.check("bun.lockb", b"#!/usr/bin/env bun\nbun-lockfile-format-v0\n\0\1\2\3")

    def test_cpan_distribution_without_version(self):
        self.check("cpanfile.snapshot", b"# carton snapshot format: version 1.0\nDISTRIBUTIONS\n  Some-Dist\n    pathname: A/Some-Dist.tar.gz\n")


if __name__ == "__main__":
    unittest.main()
