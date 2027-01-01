#!/usr/bin/env python3
"""review of d47d698, part ya: a chain gone to with -g that ends goes back to the caller's caller, not to the next rule, so a
later DROP must not read as blocked; chains that jump to the same chain many times are worked out once (no hang); chains
deeper than are read are not taken as blocked. Made-up iptables -S text only, nothing is run."""
import os
import sys
import time
import unittest
from importlib.machinery import SourceFileLoader

sys.dont_write_bytecode = True
H = SourceFileLoader("ha_r33ya", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-hostaudit")).load_module()
SS = 'LISTEN 0 128 0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=5,fd=6))\n'


class Rules(unittest.TestCase):
    def setUp(self):
        saved = {n: getattr(H, n) for n in ("run", "command_of", "web_panels")}
        self.addCleanup(lambda: [setattr(H, k, v) for k, v in saved.items()])
        if not hasattr(os, "geteuid"):
            os.geteuid = lambda: 0
            self.addCleanup(delattr, os, "geteuid")

    def look(self, ipt):
        """open, blocked or unknown for Redis on 6379"""
        out = {"ss": SS, "ip": "", "ufw": None, "iptables": ipt, "ip6tables": "-P INPUT DROP\n", "nft": None, "docker": None}
        H.run, H.command_of, H.web_panels = (lambda *a: out[a[0]]), (lambda pid: ""), (lambda root, **k: {})
        finds, unread, _ = H.exposed()
        return "open" if finds else "unknown" if unread else "blocked"

    def test_goto(self):
        for ipt, want in (
                ("-P INPUT ACCEPT\n-N TCP\n-A TCP -p tcp -m tcp --dport 22 -j ACCEPT\n-A INPUT -p tcp -g TCP\n-A INPUT -j DROP\n", "open"),
                ("-P INPUT ACCEPT\n-N T\n-A T -p tcp -m tcp --dport 6379 -j RETURN\n-A INPUT -p tcp -g T\n-A INPUT -j DROP\n", "open"),
                ("-P INPUT ACCEPT\n-N T\n-A INPUT -m set --match-set x src -g T\n-A INPUT -j DROP\n", "unknown"),
                ("-P INPUT DROP\n-N X1\n-N X2\n-A X2 -p tcp -m tcp --dport 22 -j ACCEPT\n-A X1 -p tcp -g X2\n-A X1 -j DROP\n"
                 "-A INPUT -j X1\n-A INPUT -p tcp -m tcp --dport 6379 -j ACCEPT\n", "open"),
                ("-P INPUT ACCEPT\n-N T\n-A T -p tcp -m tcp --dport 6379 -j DROP\n-A INPUT -p tcp -g T\n", "blocked"),
                ("-P INPUT DROP\n-N T\n-A T -p tcp -m tcp --dport 22 -j ACCEPT\n-A INPUT -p tcp -g T\n"
                 "-A INPUT -p tcp -m tcp --dport 6379 -j ACCEPT\n", "blocked")):
            self.assertEqual(self.look(ipt), want, ipt)

    def test_deep_chains_not_blocked(self):
        ipt = "-P INPUT DROP\n" + "".join("-N C%d\n-A C%d -j C%d\n" % (i, i, i + 1) for i in range(14))
        ipt += "-N C14\n-A C14 -p tcp -m tcp --dport 6379 -j ACCEPT\n-A INPUT -j C0\n"
        self.assertNotEqual(self.look(ipt), "blocked")

    def test_fan_out_is_quick(self):
        k, n = 8, 10
        ipt = "-P INPUT DROP\n" + "".join("-A C%d -m set --match-set s%d src -j C%d\n" % (i, j, i + 1) for i in range(n) for j in range(k))
        ipt += "-A INPUT -j C0\n-A C%d -p tcp -j DROP\n" % n
        start = time.time()
        self.assertEqual(self.look(ipt), "blocked")
        self.assertLess(time.time() - start, 5)


if __name__ == "__main__":
    unittest.main()
