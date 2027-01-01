#!/usr/bin/env python3
"""An allow list for half the internet split over several rules (one set, rule or map entry for each part) is not "blocked":
the address blocks of all such rules are added up, in nftables and iptables. Made-up rule lists only: no command is run,
no firewall is touched."""
import os
import sys
import unittest
from importlib.machinery import SourceFileLoader

sys.dont_write_bytecode = True
H = SourceFileLoader("ha_r40_qc_02", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-hostaudit")).load_module()
WHERE = {"family": "inet", "table": "t"}
SADDR = {"payload": {"protocol": "ip", "field": "saddr"}}
P = lambda n: {"prefix": {"addr": "%d.0.0.0" % n, "len": 8}}
# every other /8, in four parts of 32 (each part alone is an eighth of IPv4): half of all IPv4 addresses
PARTS = [[P(n) for n in range(k, k + 64, 2)] for k in (0, 64, 128, 192)]


def nft(rules, extra=()):
    items = [{"table": {"family": "inet", "name": "t"}}] + [{k: dict(WHERE, **x)} for k, x in extra]
    items.append({"chain": dict(WHERE, name="input", type="filter", hook="input", policy="drop")})
    items += [{"rule": dict(WHERE, chain="input", expr=e)} for e in rules]
    return H.nft_verdict(items, 6379, "4", {"eth0"}, True, False)


def accept(right):
    return [{"match": {"op": "==", "left": SADDR, "right": right}}, {"accept": None}]


def ipt(text):
    policy, chains = H.tables_rules(text)
    doubt = set()
    got = H.walk(chains, "INPUT", 6379, 6379, False, doubt) or policy
    return H.settled("DROP" if got != "ACCEPT" else "ACCEPT", doubt)


class Split(unittest.TestCase):
    def test_nft_anonymous_sets(self):
        self.assertEqual(nft([accept({"set": p}) for p in PARTS]), "unknown")

    def test_nft_named_sets(self):
        rules = [accept("@s%d" % i) for i in range(4)]
        self.assertEqual(nft(rules, [("set", {"name": "s%d" % i, "elem": PARTS[i]}) for i in range(4)]), "unknown")

    def test_nft_one_rule_each(self):
        self.assertEqual(nft([accept(p) for part in PARTS for p in part]), "unknown")

    def test_nft_verdict_maps(self):
        rules = [[{"vmap": {"key": SADDR, "data": {"set": [[p, {"accept": None}] for p in part]}}}] for part in PARTS]
        self.assertEqual(nft(rules), "unknown")

    def test_iptables_one_rule_each(self):
        text = "-P INPUT DROP\n" + "".join("-A INPUT -s %d.0.0.0/8 -p tcp -m tcp --dport 6379 -j ACCEPT\n" % n for n in range(0, 256, 2))
        self.assertEqual(ipt(text), "unknown")

    def test_few_blocks_still_blocked(self):
        self.assertEqual(nft([accept({"set": PARTS[0]})]), "blocked")
        self.assertEqual(nft([accept(p) for p in PARTS[0][:5]]), "blocked")
        text = "-P INPUT DROP\n" + "".join("-A INPUT -s %d.0.0.0/8 -p tcp -m tcp --dport 6379 -j ACCEPT\n" % n for n in range(1, 40))
        self.assertEqual(ipt(text), "blocked")

    def test_drops_for_many_blocks_are_not_added(self):
        # a long block list in front of an ACCEPT keeps the port open
        rules = [[{"match": {"op": "==", "left": SADDR, "right": {"set": p}}}, {"drop": None}] for p in PARTS]
        rules.append([{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 6379}}, {"accept": None}])
        self.assertEqual(nft(rules), "open")


if __name__ == "__main__":
    unittest.main()
