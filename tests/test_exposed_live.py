#!/usr/bin/env python3
"""parity/exposed_live.py on made-up records: nothing is run and nothing is contacted."""
import os
import sys
import unittest
from importlib.machinery import SourceFileLoader

sys.dont_write_bytecode = True
L = SourceFileLoader("exposed_live", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "parity", "exposed_live.py")).load_module()


def record(*rows):
    return {"ports": [{"port": p, "family": "4", "verdict": v} for p, v in rows]}


class Outside(unittest.TestCase):
    def test_compare(self):
        got = L.outside(record((1, "open"), (2, "blocked"), (3, "blocked"), (4, "unknown"), (5, "open")), "127.0.0.1",
                        reach=lambda a, f, p: {1: "connected", 2: "no answer", 3: "connected"}.get(p, "no answer"))
        results = [r["result"].split(":")[0] for r in got["ports"]]
        self.assertEqual(results, ["agrees", "agrees", "WRONG", "not judged", "differs"])
        self.assertTrue(got["outside_reached"])

    def test_nothing_answered_proves_nothing(self):
        got = L.outside(record((2, "blocked")), "127.0.0.1", reach=lambda a, f, p: "no answer")
        self.assertFalse(got["outside_reached"])


if __name__ == "__main__":
    unittest.main()
