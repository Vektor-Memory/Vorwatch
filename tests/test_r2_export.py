#!/usr/bin/env python3
"""SBOM licence expressions keep their brackets; a VEX export of a not_affected decision imports again."""
import importlib.machinery
import importlib.util
import os
import unittest

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


class Export(unittest.TestCase):
    def test_licence_brackets(self):
        name = load("vorwatch-sbom").spdx_name
        for text in ("(MIT OR Apache-2.0) AND Unicode-DFS-2016", "MIT AND (BSD-3-Clause OR Apache-2.0)",
                     "(MIT OR ISC) AND (BSD-3-Clause OR Apache-2.0)"):
            self.assertEqual(name(text), text)
        self.assertEqual(name("(MIT OR Apache 2.0)"), "MIT OR Apache-2.0")
        self.assertEqual(name("Some licence (version 2)"), "Some licence (version 2)")

    def test_vex_round_trip(self):
        history, triage, openvex = load("vorwatch-cvehistory"), load("vorwatch-triage"), load("vorwatch-openvex")
        entry = {"id": "CVE-2020-0001", "eco": "npm", "name": "left-pad", "package": "left-pad", "version": "1.0.0",
                 "place": "/srv/a/package-lock.json", "fixed": "1.0.1", "tool": "npm", "status": "open"}
        decided = [{"id": "CVE-2020-0001", "package": "left-pad", "version": "1.0.0", "state": "not_affected",
                    "justification": "code_not_reachable", "detail": "never called"}]
        for kind, read in (("openvex", openvex.import_openvex), ("cyclonedx", triage.import_vex)):
            got, bad = read(history.vex({"entries": [entry]}, decided, kind, "2027-01-01T00:00:00Z"))
            self.assertEqual(bad, [], kind)
            self.assertEqual([(d["state"], d["justification"]) for d in got], [("not_affected", "code_not_reachable")], kind)


if __name__ == "__main__":
    unittest.main()
