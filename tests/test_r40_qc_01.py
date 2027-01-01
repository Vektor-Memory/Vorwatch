#!/usr/bin/env python3
"""iptables: an ACCEPT for a source block shorter than /8 (0.0.0.0/1, 2000::/3) lets half or all of the internet in, so the
port is not "blocked". Made-up iptables -S text only: no command is run, no firewall is touched."""
import os
import sys
import unittest
from importlib.machinery import SourceFileLoader

sys.dont_write_bytecode = True
H = SourceFileLoader("ha_r40_qc_01", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-hostaudit")).load_module()


def verdict(text, port=6379):
    policy, chains = H.tables_rules(text)
    doubt = set()
    got = H.walk(chains, "INPUT", port, port, False, doubt) or policy
    return H.settled("DROP" if got != "ACCEPT" else "ACCEPT", doubt)


class WideSource(unittest.TestCase):
    def test_two_halves(self):
        text = ("-P INPUT DROP\n-A INPUT -s 0.0.0.0/1 -p tcp -m tcp --dport 6379 -j ACCEPT\n"
                "-A INPUT -s 128.0.0.0/1 -p tcp -m tcp --dport 6379 -j ACCEPT\n")
        self.assertNotEqual(verdict(text), "blocked")

    def test_ipv6_global_unicast(self):
        self.assertNotEqual(verdict("-P INPUT DROP\n-A INPUT -s 2000::/3 -p tcp -m tcp --dport 6379 -j ACCEPT\n"), "blocked")

    def test_some_callers_still_blocked(self):
        self.assertEqual(verdict("-P INPUT DROP\n-A INPUT -s 203.0.113.0/24 -p tcp -m tcp --dport 6379 -j ACCEPT\n"), "blocked")
        self.assertEqual(verdict("-P INPUT DROP\n-A INPUT -s 10.0.0.0/8 -p tcp -m tcp --dport 6379 -j ACCEPT\n"), "blocked")
        self.assertEqual(verdict("-P INPUT DROP\n-A INPUT -s 1.0.0.0/8 -p tcp -m tcp --dport 6379 -j ACCEPT\n"), "blocked")

    def test_drop_for_wide_source_not_final(self):
        # a DROP for half the internet does not close the port for the other half
        text = "-P INPUT ACCEPT\n-A INPUT -s 0.0.0.0/1 -p tcp -m tcp --dport 6379 -j DROP\n"
        self.assertNotEqual(verdict(text), "blocked")


if __name__ == "__main__":
    unittest.main()
