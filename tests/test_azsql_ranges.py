#!/usr/bin/env python3
"""Azure SQL firewall rules that only between them let everyone in. Made-up data, no cloud."""
import importlib.machinery
import importlib.util
import os
import sys
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("cloudrules", os.path.join(BIN, "vorwatch-cloudrules"))
rules = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(rules)
LOW = ("0.0.0.0", "127.255.255.255")
HIGH = ("128.0.0.0", "255.255.255.255")


def finds(*servers):
    data = rules.load_data()
    data["rules"] = [r for r in data["rules"] if r["id"] == "AZ-SQL-FIREWALL"]
    found = []

    class Run:
        stats = []

        def find(self, _, severity, where, title, *rest):
            found.append((severity, where))

        def err(self, _, text):
            raise AssertionError(text)

    class Cli:
        provider = "azure"

        def get(self, command, extra=(), label="", absent=()):
            if command == "sql server list":
                return [{"name": "s%d" % i, "resourceGroup": "g"} for i in range(len(servers))]
            return [{"startIpAddress": a, "endIpAddress": b} for a, b in servers[int(extra[1][1:])]]

    rules.Scan(Cli(), Run(), data).scan()
    return found


class Test(unittest.TestCase):
    def test_parts_that_add_up(self):
        self.assertEqual(finds([LOW, HIGH]), [("HIGH", "SQL server s0")])
        self.assertEqual(finds([("0.0.0.0", "99.255.255.255"), ("100.0.0.0", "255.255.255.255")]), [("HIGH", "SQL server s0")])

    def test_reported_once(self):
        self.assertEqual(finds([("0.0.0.0", "255.255.255.255"), LOW]), [("HIGH", "SQL server s0")])

    def test_not_the_whole_internet(self):
        self.assertEqual(finds([LOW], [HIGH]), [])   # two servers are not added together
        self.assertEqual(finds([LOW, ("128.0.0.1", "255.255.255.255")]), [])
        self.assertEqual(finds([("0.0.0.0", "0.0.0.0"), ("x", None), ("9.0.0.9", "9.0.0.1")]), [])


if __name__ == "__main__":
    unittest.main()
