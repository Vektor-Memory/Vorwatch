#!/usr/bin/env python3
"""The lockfile and manifest readers that parity row G2 claims, one small file each. No network.
Every reader must give the package it was handed; an emptied reader fails here (round 8: 15 of 25 did not)."""
import importlib.machinery
import importlib.util
import os
import tempfile
import unittest

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader("t_" + name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


LOCKS = {
    "package-lock.json": ('{"lockfileVersion": 3, "packages": {"": {"name": "app"}, "node_modules/lodash": {"version": "4.17.15"}}}',
                          ("npm", "lodash", "4.17.15")),
    "npm-shrinkwrap.json": ('{"lockfileVersion": 1, "dependencies": {"minimist": {"version": "1.2.0"}}}', ("npm", "minimist", "1.2.0")),
    "yarn.lock": ('# yarn lockfile v1\n\nlodash@^4.17.0:\n  version "4.17.15"\n', ("npm", "lodash", "4.17.15")),
    "pnpm-lock.yaml": ("lockfileVersion: '9.0'\npackages:\n\n  lodash@4.17.15:\n    resolution: {integrity: x}\n", ("npm", "lodash", "4.17.15")),
    "requirements.txt": ("requests==2.19.0\n", ("PyPI", "requests", "2.19.0")),
    "pyproject.toml": ('[project]\nname = "a"\ndependencies = ["requests==2.19.0"]\n', ("PyPI", "requests", "2.19.0")),
    "poetry.lock": ('[[package]]\nname = "requests"\nversion = "2.19.0"\n', ("PyPI", "requests", "2.19.0")),
    "Pipfile.lock": ('{"default": {"requests": {"version": "==2.19.0"}}}', ("PyPI", "requests", "2.19.0")),
    "go.mod": ("module a\n\ngo 1.21\n\nrequire (\n\tgolang.org/x/text v0.3.0\n)\n", ("Go", "golang.org/x/text", "0.3.0")),
    "Cargo.lock": ('[[package]]\nname = "smallvec"\nversion = "1.6.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n',
                   ("crates.io", "smallvec", "1.6.0")),
    "composer.lock": ('{"packages": [{"name": "guzzlehttp/guzzle", "version": "v7.4.0"}]}', ("Packagist", "guzzlehttp/guzzle", "7.4.0")),
    "gradle.lockfile": ("org.yaml:snakeyaml:1.30=runtimeClasspath\nempty=\n", ("Maven", "org.yaml:snakeyaml", "1.30")),
    "packages.lock.json": ('{"version": 1, "dependencies": {"net8.0": {"Newtonsoft.Json": {"type": "Direct", "resolved": "12.0.1"}}}}',
                           ("NuGet", "Newtonsoft.Json", "12.0.1")),
    "packages.config": ('<?xml version="1.0"?>\n<packages>\n  <package id="Newtonsoft.Json" version="12.0.1" />\n</packages>\n',
                        ("NuGet", "Newtonsoft.Json", "12.0.1")),
    "Directory.Packages.props": ('<Project>\n  <ItemGroup>\n    <PackageVersion Include="Newtonsoft.Json" Version="12.0.1" />\n'
                                 '  </ItemGroup>\n</Project>\n', ("NuGet", "Newtonsoft.Json", "12.0.1")),
    "pom.xml": ('<project><groupId>me</groupId><artifactId>app</artifactId><version>1</version><dependencies><dependency>'
                '<groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>1.30</version></dependency></dependencies></project>',
                ("Maven", "org.yaml:snakeyaml", "1.30")),
}


class Readers(unittest.TestCase):
    def test_each_reader_gives_its_package(self):
        lib = load("vorwatch-libscan")
        with tempfile.TemporaryDirectory() as t:
            for name, (text, want) in LOCKS.items():
                folder = os.path.join(t, name.replace(".", "_"))   # one folder each: no lock file beside a manifest
                os.makedirs(folder)
                path = os.path.join(folder, name)
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
                self.assertIn(want, list(lib.parse_file(path)), name)

    def test_every_listed_reader_is_covered(self):
        lib = load("vorwatch-libscan")
        elsewhere = {"bun.lock", "bun.lockb", "pubspec.lock", "mix.lock", "conan.lock", "Package.resolved", "pylock.toml",
                     "build.sbt.lock", "Manifest.toml", "Gemfile.lock", "gems.locked", "uv.lock", "pdm.lock"}
        more = set(load("vorwatch-morelocks").READERS)
        missing = set(lib.PARSERS) - set(LOCKS) - elsewhere - more
        self.assertEqual(missing, set(), "a reader with no test in row G2")


if __name__ == "__main__":
    unittest.main()
