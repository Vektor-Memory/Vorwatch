#!/usr/bin/env python3
"""lockfiles in UTF-16 (PowerShell's default) or full of binary must not read as holding nothing"""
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
loader = importlib.machinery.SourceFileLoader("vw_libscan_fuzz", os.path.join(BIN, "vorwatch-libscan"))
L = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(L)

FILES = {"requirements.txt": "requests==2.0.0\n",
         "go.mod": "module x\nrequire github.com/a/b v1.0.0\n",
         "yarn.lock": 'lodash@^4:\n  version "4.0.0"\n',
         "Gemfile.lock": "GEM\n  specs:\n    rack (1.0.0)\n\n",
         "Cargo.lock": '[[package]]\nname = "a"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n',
         "package-lock.json": '{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.0.0"}}}'}


def parse(name, data):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, name)
        with open(path, "wb") as f:
            f.write(data)
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            found = L.parse_file(path)
    return found, said.getvalue()


class Encodings(unittest.TestCase):
    def test_marked_encodings_are_read(self):
        for name, text in FILES.items():
            plain = sorted(parse(name, text.encode())[0])
            self.assertTrue(plain, name)
            for encoding in ("utf-16", "utf-8-sig"):
                self.assertEqual(plain, sorted(parse(name, text.encode(encoding))[0]), name + " " + encoding)

    def test_binary_is_said(self):
        for name in FILES:
            found, said = parse(name, b"\x00\x01\x02garbage\x00" * 50)
            self.assertFalse(found, name)
            self.assertIn("ERR\t", said, name)


if __name__ == "__main__":
    unittest.main()
