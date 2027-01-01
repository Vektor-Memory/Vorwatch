#!/usr/bin/env python3
"""Folder depth and "is it under this folder" hold with the separator of the system: \\ on Windows, / elsewhere."""
import os, sys, tempfile, unittest
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader

BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")
sys.dont_write_bytecode = True
sys.path.insert(0, BIN)


def load(name):
    loader = SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    mod = module_from_spec(spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


def put(top, *parts):
    path = os.path.join(top, *parts)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write("Name: x\nVersion: 1.0\n")
    return path


class Separators(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.top = tmp.name

    def test_lockfile_depth(self):
        lib = load("vorwatch-libscan")
        near = put(self.top, "a", "b", "package-lock.json")
        put(self.top, "a", "b", "c", "package-lock.json")
        lib.DEPTH = 2
        for root in (self.top, self.top + os.sep, self.top.replace(os.sep, "/")):
            lib.ROOTS, notes = [root], []
            found = lib.walk_lockfiles(notes)
            self.assertEqual([os.path.normpath(p) for p in found], [near])
            self.assertIn("levels down", " ".join(notes))

    def test_dist_info_depth(self):
        lib = load("vorwatch-libscan")
        put(self.top, "a", "b", "c", "d", "e", "f", "deep-1.0.dist-info", "METADATA")
        lib.ROOTS, lib.DEPTH = [self.top], 1
        old = os.environ.get("VORWATCH_PAR_NO_PIP")
        os.environ["VORWATCH_PAR_NO_PIP"] = "1"
        try:
            self.assertEqual(lib.dist_infos(), {})
            lib.DEPTH = 7
            self.assertEqual(len(lib.dist_infos()), 1)
        finally:
            if old is None:
                del os.environ["VORWATCH_PAR_NO_PIP"]
            else:
                os.environ["VORWATCH_PAR_NO_PIP"] = old

    def test_backup_under(self):
        under = load("vorwatch-backup").under
        self.assertTrue(under(os.path.join(self.top, "a", "b"), self.top))
        self.assertFalse(under(self.top + "x", self.top))

    def test_history_keeps_what_was_not_searched(self):
        history = load("vorwatch-cvehistory")
        place = put(self.top, "deep", "package-lock.json")
        find = "FIND\tnpm\tx\t1.0\tCVE-2020-0001\tHIGH\t1.1\t%s" % place
        for extra, roots in ((["UNSEARCHED\t" + os.path.dirname(place)], [self.top]), ([], [])):
            store = tempfile.mkdtemp(dir=self.top)
            history.record(store, "libs", [find], "2026-01-01", roots=[self.top])
            history.record(store, "libs", extra, "2026-01-02", roots=roots)
            self.assertEqual([e["status"] for e in history.load(store)["entries"]], ["not_checked"])


if __name__ == "__main__":
    unittest.main()
