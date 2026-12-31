#!/usr/bin/env python3
"""a cut-off or malformed lock file must be said, not read as holding nothing; unusual whole files are not errors"""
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
loader = importlib.machinery.SourceFileLoader("vw_libscan_locks", os.path.join(BIN, "vorwatch-libscan"))
L = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(L)

CRATE = '[[package]]\nname = "a"\nversion = "1.0.0"\n'

BAD = {
    "yarn.lock": ['"a@^1":\n  version "1.', 'a@^1:\n  resolved "x"\n', "<html>\n", 'a@^1:\n'],
    "pnpm-lock.yaml": ["", "packages:\n", "lockfileVersion: '9.0'\nsnapshots:\n  a@1.0.0:\n",
                       "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: sha\n"],
    "Gemfile.lock": ["", "garbage\n", "GEM\n  specs:\n    rack (1.0\n", "GEM\n  specs:\n    rack (1.0.0)"],
    "gradle.lockfile": ["", "a:b:1.0=x\na:c\n", "a:b:1."],
    "go.mod": ["require (\n\ta.com/b v1.0.0\n", "module x\nrequire a.com/b\n", "<html>\n", "module x\nrequ"],
    "Cargo.lock": ["", '[[package]]\nname = "a"\n', CRATE + "[[pack\n", CRATE + 'x = "\n'],
    "poetry.lock": ["", '[[package]]\nname = "a"\nversion = "1'],
    "uv.lock": ["", 'version = 1\n[[package]]\nname = "a"\ndeps = [\n'],
    "pdm.lock": [""],
    "pylock.toml": ["", 'packages = [\n'],
    "pubspec.lock": ["", "junk\n", "packages:\n  a:\n    source: hosted\n"],
    "mix.lock": ["", '%{\n  "a": {:hex, :a, "1.0.0"},\n'],
    "Podfile.lock": ["", "junk\n"],
    "cpanfile.snapshot": ["", "# carton snapshot format: version 1.0\n"],
    "cabal.project.freeze": ["", "constraints: any.a ==1.0,\n"],
    "stack.yaml.lock": ["", "junk\n"],
    "Manifest.toml": ["", "[[deps.A]]\nversion = \"1.0\n"],
    "package-lock.json": ["", '{"packages":{'],
    "composer.lock": ["", '{"packages":['],
    "conan.lock": ["", "{"],
}

GOOD = {
    "yarn.lock": ["", "# yarn lockfile v1\n\n\n", '__metadata:\n  version: 6\n'],
    "pnpm-lock.yaml": ["lockfileVersion: '9.0'\n", "lockfileVersion: '9.0'\nsnapshots:\n\n  a@1.0.0: {}\n"],
    "Gemfile.lock": ["GEM\n  specs:\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n"],
    "gradle.lockfile": ["# header\nempty=runtimeClasspath\n"],
    "go.mod": ["", "module x", "module x\n\ngo 1.22\nrequire()\n", "module x\nrequire (\n)\nreplace a.com/b => ../b\n"],
    "Cargo.lock": ['version = 4\n', CRATE],
    "poetry.lock": ['package = []\n[metadata]\ncontent-hash = """\nx\n"""\n'],
    "uv.lock": ['version = 1\nrequires-python = ">=3.8"\n'],
    "pubspec.lock": ['packages: {}\nsdks:\n  dart: ">=3.0.0"\n'],
    "mix.lock": ["%{}\n"],
    "Podfile.lock": ["COCOAPODS: 1.15.0\n"],
    "cpanfile.snapshot": ["# carton snapshot format: version 1.0\nDISTRIBUTIONS\n"],
    "requirements.txt": ["", "# nothing\n"],
    "package-lock.json": ["{}"],
}


def said(name, text):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, name)
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            L.parse_file(path)
    return out.getvalue()


class Damaged(unittest.TestCase):
    def test_damaged_is_said(self):
        for name, texts in BAD.items():
            for text in texts:
                self.assertIn("ERR\t", said(name, text), "%s %r" % (name, text))

    def test_whole_is_not(self):
        for name, texts in GOOD.items():
            for text in texts:
                for ending in (text, text.replace("\n", "\r\n")):
                    self.assertNotIn("ERR\t", said(name, ending), "%s %r" % (name, ending))

    def test_reader_without_tomllib(self):
        for text in ('a = "x', "a = [\n", "[[pack\n", 'a = """\n'):
            with tempfile.TemporaryDirectory() as d:
                path = os.path.join(d, "f")
                with open(path, "w") as f:
                    f.write(text)
                self.assertRaises(ValueError, L._toml_lite, path)


if __name__ == "__main__":
    unittest.main()
