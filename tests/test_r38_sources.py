#!/usr/bin/env python3
"""A fresh backup source must not hide a stale one; a Rails base class named in an advisory is not an affected function."""
import importlib.machinery
import importlib.util
import os
import sys
import time
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(ROOT, "bin", name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


reach = load("vorwatch-reach")
backup = load("vorwatch-backup")


class Reach(unittest.TestCase):
    def test_base_class_in_advisory_text(self):
        advisory = {"details": "A flaw in ActiveRecord::Base allows SQL injection via order."}
        code = reach.Code.__new__(reach.Code)
        code.texts = ["class U < ActiveRecord::Base\nend\n"]
        guesses = reach.guessed_functions(advisory, "activerecord")
        self.assertEqual(reach.by_name_guess(code, guesses, True), [])
        code.texts = ["use Zorb::Static\n"]
        self.assertEqual(reach.by_name_guess(code, ["Zorb::Static"], True), ["Zorb::Static"])


class Sources(unittest.TestCase):
    def run_sources(self, snaps, replaced=None):
        rec = backup.Record({"name": "k", "tool": "kopia", "max_age_hours": 26})
        backup.other_sources(rec, snaps, lambda s: s["path"], lambda s: s["path"], "kopia", replaced)
        return [(c["id"], c["severity"], c["text"]) for c in rec.checks]

    def snap(self, path, hours, errors=0, size=100, files=2):
        return {"path": path, "time": time.time() - hours * 3600, "errors": errors, "size": size, "files": files}

    def test_stale_source_with_errors(self):
        found = self.run_sources([self.snap("/a", 1), self.snap("/b", 90 * 24, errors=3)])
        self.assertEqual([c[:2] for c in found], [("age", "HIGH"), ("errors", "MEDIUM")])
        self.assertTrue(all("/b" in c[2] for c in found))

    def test_size_per_source_and_replaced(self):
        found = self.run_sources([self.snap("/a", 1), self.snap("/b", 2, size=10), self.snap("/b", 3, size=100)])
        self.assertEqual([c[:2] for c in found], [("size", "MEDIUM")])
        self.assertEqual(self.run_sources([self.snap("/a", 1), self.snap("/b", 900)], lambda s: True), [])


if __name__ == "__main__":
    unittest.main()
