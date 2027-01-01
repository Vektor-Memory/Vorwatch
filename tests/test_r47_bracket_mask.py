#!/usr/bin/env python3
"""A "[" inside a quoted list item must not leave the list's passwords in clear."""
import importlib.machinery
import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_l = importlib.machinery.SourceFileLoader("cloud_r47", os.path.join(ROOT, "bin", "vorwatch-cloud"))
cloud = importlib.util.module_from_spec(importlib.util.spec_from_loader("cloud_r47", _l))
_l.exec_module(cloud)


class BracketInList(unittest.TestCase):
    def test_masked(self):
        for line in ('{"password": ["P4ss[word1!x", "Other9Secret!"]}', '{"password": ["P4ss]word1!x", "Other9Secret!"]}'):
            out = cloud.redact(line)
            self.assertNotIn("word1!x", out)
            self.assertNotIn("Other9Secret!", out)


if __name__ == "__main__":
    unittest.main()
