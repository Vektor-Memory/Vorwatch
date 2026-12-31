#!/usr/bin/env python3
"""firewalld: rich rules that each let in one /8 add up; 128 of them (half the internet) do not make the port "blocked".
Made-up firewall-cmd output only: no command is run, no firewall is touched."""
import os
import sys
import unittest
from importlib.machinery import SourceFileLoader

sys.dont_write_bytecode = True
H = SourceFileLoader("ha_r40_qc_04", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-hostaudit")).load_module()
RULE = 'family="ipv4" source address="%d.0.0.0/8" port port="6379" protocol="tcp" accept'


def zone(rich):
    text = ("public\n  target: default\n  services: \n  ports: \n  protocols: \n  forward-ports: \n  source-ports: \n"
            "  rich rules: \n%s" % "".join("\trule %s\n" % r for r in rich))
    fire = H.Firewalld()
    fire.ask = lambda *a: text if a[0] == "--info-zone=public" else None
    return fire.zone("public", 6379, "4")


class SplitRich(unittest.TestCase):
    def test_half_the_internet(self):
        self.assertEqual(zone([RULE % n for n in range(0, 256, 2)]), "unknown")

    def test_some_callers_still_blocked(self):
        self.assertEqual(zone([RULE % n for n in range(1, 20)]), "blocked")
        self.assertEqual(zone(['family="ipv4" source address="10.0.0.0/8" port port="6379" protocol="tcp" accept']), "blocked")

    def test_other_port_not_added(self):
        rules = ['family="ipv4" source address="%d.0.0.0/8" port port="22" protocol="tcp" accept' % n for n in range(0, 256, 2)]
        self.assertEqual(zone(rules), "blocked")


if __name__ == "__main__":
    unittest.main()
