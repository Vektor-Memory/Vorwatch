#!/usr/bin/env python3
"""nftables: an accept for a list of address blocks that together cover much of the internet is not "blocked". Anonymous
sets and verdict maps are judged like named sets. Made-up rule lists only: no command is run, no firewall is touched."""
import os
import sys
import unittest
from importlib.machinery import SourceFileLoader

sys.dont_write_bytecode = True
H = SourceFileLoader("ha_r39_pc_01", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-hostaudit")).load_module()
WHERE = {"family": "inet", "table": "t"}
SADDR = {"payload": {"protocol": "ip", "field": "saddr"}}
# every other /8 (not neighbours, so nft does not join them): half of all IPv4 addresses
HALF = [{"prefix": {"addr": "%d.0.0.0" % n, "len": 8}} for n in range(0, 256, 2)]


def verdict(rules, extra=()):
    items = [{"table": {"family": "inet", "name": "t"}}] + [{k: dict(WHERE, **x)} for k, x in extra]
    items.append({"chain": dict(WHERE, name="input", type="filter", hook="input", policy="drop")})
    items += [{"rule": dict(WHERE, chain="input", expr=e)} for e in rules]
    return H.nft_verdict(items, 6379, "4", {"eth0"}, True, False)


class Wide(unittest.TestCase):
    def test_anonymous_set(self):
        rule = [{"match": {"op": "==", "left": SADDR, "right": {"set": HALF}}}, {"accept": None}]
        self.assertEqual(verdict([rule]), "unknown")

    def test_verdict_map(self):
        rule = [{"vmap": {"key": SADDR, "data": {"set": [[p, {"accept": None}] for p in HALF]}}}]
        self.assertEqual(verdict([rule]), "unknown")

    def test_named_set_unchanged(self):
        rule = [{"match": {"op": "==", "left": SADDR, "right": "@a"}}, {"accept": None}]
        self.assertEqual(verdict([rule], [("set", {"name": "a", "elem": HALF})]), "unknown")

    def test_few_blocks_still_blocked(self):
        few = HALF[:3]
        self.assertEqual(verdict([[{"match": {"op": "==", "left": SADDR, "right": {"set": few}}}, {"accept": None}]]), "blocked")
        self.assertEqual(verdict([[{"vmap": {"key": SADDR, "data": {"set": [[p, {"accept": None}] for p in few]}}}]]), "blocked")


if __name__ == "__main__":
    unittest.main()
