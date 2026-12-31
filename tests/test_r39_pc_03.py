#!/usr/bin/env python3
"""firewalld: TCP named by its number (6) in a zone, a service or a rich rule lets every TCP port in. Made-up firewall-cmd output only: no command is run, no firewall is touched."""
import os
import sys
import unittest
from importlib.machinery import SourceFileLoader

sys.dont_write_bytecode = True
H = SourceFileLoader("ha_r39_pc_03", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-hostaudit")).load_module()


def zone(rich=(), protocols="", service_protocols=""):
    text = ("public\n  target: default\n  services: redis\n  ports: \n  protocols: %s\n  forward-ports: \n  source-ports: \n"
            "  rich rules: \n%s" % (protocols, "".join("\trule %s\n" % r for r in rich)))
    other = "redis\n  ports: 22/tcp\n  protocols: %s\n" % service_protocols
    fire = H.Firewalld()
    fire.ask = lambda *a: text if a[0] == "--info-zone=public" else other if a[0] == "--info-service=redis" else None
    return fire.zone("public", 6379, "4")


class Number(unittest.TestCase):
    def test_zone_protocols(self):
        self.assertEqual(zone(protocols="6"), "unknown")
        self.assertEqual(zone(protocols="tcp"), "unknown")

    def test_service_protocols(self):
        self.assertEqual(zone(service_protocols="6"), "unknown")

    def test_rich_protocol(self):
        self.assertEqual(zone(['protocol value="6" accept']), "open")
        self.assertEqual(zone(['protocol value="17" accept']), "blocked")


if __name__ == "__main__":
    unittest.main()
