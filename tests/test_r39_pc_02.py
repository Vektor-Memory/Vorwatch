#!/usr/bin/env python3
"""firewalld: a rich forward-port rule sends port 80 to the local port, so the port is not "blocked". Made-up firewall-cmd output only: no command is run, no firewall is touched."""
import os
import sys
import unittest
from importlib.machinery import SourceFileLoader

sys.dont_write_bytecode = True
H = SourceFileLoader("ha_r39_pc_02", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-hostaudit")).load_module()


def zone(rich=(), protocols="", service_protocols=""):
    text = ("public\n  target: default\n  services: redis\n  ports: \n  protocols: %s\n  forward-ports: \n  source-ports: \n"
            "  rich rules: \n%s" % (protocols, "".join("\trule %s\n" % r for r in rich)))
    other = "redis\n  ports: 22/tcp\n  protocols: %s\n" % service_protocols
    fire = H.Firewalld()
    fire.ask = lambda *a: text if a[0] == "--info-zone=public" else other if a[0] == "--info-service=redis" else None
    return fire.zone("public", 6379, "4")


class ForwardPort(unittest.TestCase):
    def test_rich_forward_port(self):
        self.assertEqual(zone(['family="ipv4" forward-port port="80" protocol="tcp" to-port="6379"']), "unknown")

    def test_others_unchanged(self):
        self.assertEqual(zone(['family="ipv4" masquerade']), "blocked")
        self.assertEqual(zone(['family="ipv4" port port="6379" protocol="tcp" accept']), "open")


if __name__ == "__main__":
    unittest.main()
