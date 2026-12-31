#!/usr/bin/env python3
"""A project's own folders in a lock file (workspaces, path gems, local folders) are not published packages."""
import importlib.machinery
import importlib.util
import json
import os
import tempfile
import unittest

_l = importlib.machinery.SourceFileLoader("vwlib_r2", os.path.join(os.path.dirname(__file__), "..", "bin", "vorwatch-libscan"))
lib = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwlib_r2", _l))
_l.exec_module(lib)


class OwnFolders(unittest.TestCase):
    def names(self, name, text):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, name)
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
            return sorted(k[1] for k in lib.parse_file(path))

    def test_npm_workspaces(self):
        lock = {"lockfileVersion": 3, "packages": {
            "": {"name": "root", "version": "1.0.0"},
            "packages/a": {"name": "own-a", "version": "1.0.0"},
            "node_modules/own-a": {"resolved": "packages/a", "link": True},
            "packages/a/node_modules/nested": {"version": "2.0.0"},
            "node_modules/dep": {"version": "3.0.0"}}}
        self.assertEqual(self.names("package-lock.json", json.dumps(lock)), ["dep", "nested"])

    def test_gem_path(self):
        lock = ("PATH\n  remote: engines/own\n  specs:\n    own (0.1.0)\n\n"
                "GIT\n  remote: https://example.com/fork.git\n  specs:\n    forked (1.0.0)\n\n"
                "GEM\n  remote: https://rubygems.org/\n  specs:\n    rake (13.0.0)\n\nPLATFORMS\n  ruby\n")
        self.assertEqual(self.names("Gemfile.lock", lock), ["forked", "rake"])

    def test_yarn_local_folders(self):
        lock = ('"own@file:./own":\n  version "1.0.0"\n\n'
                '"berry@file:./b::locator=app%40workspace%3A.":\n  version: 0.0.0\n\n'
                '"port@portal:../p::locator=app%40workspace%3A.":\n  version: 0.0.0\n\n'
                '"packed@file:./vendor/packed-1.0.0.tgz":\n  version "1.0.0"\n\n'
                'dep@^1.0.0:\n  version "1.0.1"\n')
        self.assertEqual(self.names("yarn.lock", lock), ["dep", "packed"])


if __name__ == "__main__":
    unittest.main()
