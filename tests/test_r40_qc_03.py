#!/usr/bin/env python3
"""A rule list with a value of an odd shape (a prefix length that is not a number) gives "unknown" for that port; it does not
crash the whole exposed check, which would hide every other open port. Made-up rule lists only: no command is run."""
import os
import sys
import unittest
from importlib.machinery import SourceFileLoader

sys.dont_write_bytecode = True
H = SourceFileLoader("ha_r40_qc_03", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-hostaudit")).load_module()
WHERE = {"family": "inet", "table": "t"}
SADDR = {"payload": {"protocol": "ip", "field": "saddr"}}


def wall(items):
    w = object.__new__(H.Firewall)
    w.ufw, w.on, w.rules, w.nft, w.items, w.devices, w.firewalld = None, False, {"4": "", "6": ""}, "x", items, {"eth0"}, None
    return w


class OddShape(unittest.TestCase):
    def test_bad_prefix_length(self):
        items = [{"table": {"family": "inet", "name": "t"}},
                 {"set": dict(WHERE, name="a", elem=[{"prefix": {"addr": "1.0.0.0", "len": "x"}}])},
                 {"chain": dict(WHERE, name="input", type="filter", hook="input", policy="drop")},
                 {"rule": dict(WHERE, chain="input", expr=[{"match": {"op": "==", "left": SADDR, "right": "@a"}}, {"accept": None}])}]
        self.assertEqual(wall(items).port(6379, "4"), "unknown")

    def test_plain_rules_unchanged(self):
        items = [{"table": {"family": "inet", "name": "t"}},
                 {"chain": dict(WHERE, name="input", type="filter", hook="input", policy="drop")}]
        self.assertEqual(wall(items).port(6379, "4"), "blocked")


if __name__ == "__main__":
    unittest.main()
