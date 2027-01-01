#!/usr/bin/env python3
"""Jumps to your own chains, named sets, verdict maps and firewalld rich rules worked out. Made-up command output only: no
command is run and no firewall is touched. The same shapes were compared with real connections in throwaway containers."""
import json
import os
import sys
import unittest
from importlib.machinery import SourceFileLoader

sys.dont_write_bytecode = True
H = SourceFileLoader("ha_r37", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-hostaudit")).load_module()


def dport(right):
    return {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": right}}


def jump(name, kind="jump"):
    return {kind: {"target": name}}


ACCEPT, DROP, RETURN = {"accept": None}, {"drop": None}, {"return": None}


def verdict(policy, chains, extra=()):
    """chains: {name: [rules]}; "input" is the base chain"""
    where = {"family": "inet", "table": "t"}
    items = [{"table": {"family": "inet", "name": "t"}}] + [{k: dict(where, **v)} for k, v in extra]
    for name, rules in chains.items():
        hook = {"type": "filter", "hook": "input", "policy": policy} if name == "input" else {}
        items.append({"chain": dict(where, name=name, **hook)})
        items += [{"rule": dict(where, chain=name, expr=e)} for e in rules]
    return H.nft_verdict(items, 6379, "4", {"eth0"}, True, False)


class Chains(unittest.TestCase):
    def test_jump_goto_return(self):
        one = {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "9.9.9.9"}}
        some = {"limit": {"rate": 1}}
        for want, policy, chains in (
                ("open", "drop", {"input": [[jump("a")]], "a": [[dport(6379), ACCEPT]]}),
                ("blocked", "drop", {"input": [[jump("a")]], "a": [[dport(22), ACCEPT]]}),
                ("open", "drop", {"input": [[jump("a")], [dport(6379), ACCEPT]], "a": [[RETURN], [DROP]]}),
                ("blocked", "drop", {"input": [[jump("a", "goto")], [dport(6379), ACCEPT]], "a": []}),
                ("open", "accept", {"input": [[jump("a", "goto")], [DROP]], "a": []}),
                ("blocked", "accept", {"input": [[jump("a")]], "a": [[jump("b")]], "b": [[dport(6379), DROP]]}),
                # a jump that only some callers take, then a drop for everyone
                ("unknown", "accept", {"input": [[some, jump("a", "goto")], [DROP]], "a": []}),
                ("blocked", "drop", {"input": [[one, jump("a")]], "a": [[ACCEPT]]}),
                ("unknown", "drop", {"input": [[jump("gone")]]}),
                ("unknown", "drop", {"input": [[jump("a")]], "a": [[jump("a")]]})):
            self.assertEqual(verdict(policy, chains), want, chains)

    def test_named_sets(self):
        rule = {"input": [[dport("@p"), ACCEPT]]}
        for want, body in (("open", {"elem": [22, {"range": [6000, 7000]}]}), ("blocked", {"elem": [22]}), ("blocked", {}),
                           ("open", {"elem": [{"elem": {"val": 6379, "counter": {}}}]}),
                           ("unknown", {"elem": [6379], "flags": ["timeout"]}),
                           ("unknown", {"elem": [{"elem": {"val": 6379, "expires": 3}}]}),
                           ("unknown", {"flags": ["dynamic"]})):
            self.assertEqual(verdict("drop", rule, [("set", dict(body, name="p"))]), want, body)
        other = {"match": {"op": "!=", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "@p"}}
        self.assertEqual(verdict("accept", {"input": [[other, DROP]]}, [("set", {"name": "p"})]), "blocked")
        saddr = {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "@a"}}
        halves = [{"prefix": {"addr": a, "len": 8}} for a in ["%d.0.0.0" % n for n in range(128)]]
        self.assertEqual(verdict("drop", {"input": [[saddr, ACCEPT]]}, [("set", {"name": "a", "elem": halves})]), "unknown")
        added = [{"set": {"op": "add", "elem": {}, "set": "@p"}}]
        self.assertEqual(verdict("drop", {"input": [added, [dport("@p"), ACCEPT]]}, [("set", {"name": "p", "elem": [22]})]),
                         "unknown")

    def test_verdict_maps(self):
        key = dport(0)["match"]["left"]

        def vmap(data):
            return {"vmap": {"key": key, "data": data}}
        inline = {"set": [[22, ACCEPT], [6379, jump("a")]]}
        self.assertEqual(verdict("drop", {"input": [[vmap(inline)]], "a": [[ACCEPT]]}), "open")
        self.assertEqual(verdict("drop", {"input": [[vmap(inline)]], "a": []}), "blocked")
        self.assertEqual(verdict("accept", {"input": [[vmap("@m")]]}, [("map", {"name": "m", "elem": [[6379, DROP]]})]),
                         "blocked")
        self.assertEqual(verdict("accept", {"input": [[vmap("@m")], [DROP]]},
                                 [("map", {"name": "m", "elem": [[6379, ACCEPT]]})]), "open")
        self.assertEqual(verdict("drop", {"input": [[vmap("@gone")]]}), "unknown")


class Rich(unittest.TestCase):
    def look(self, rich, family="4", ports="", target="default"):
        zone = ("public\n  target: %s\n  services: \n  ports: %s\n  protocols: \n  forward-ports: \n  source-ports: \n"
                "  rich rules: \n%s" % (target, ports, "".join("\trule %s\n" % r for r in rich)))
        fire = H.Firewalld()
        fire.ask = lambda *a: zone if a[0] == "--info-zone=public" else "redis\n  ports: 6379/tcp\n  protocols: \n"
        return fire.zone("public", 6379, family)

    def test_rich_rules(self):
        port = 'port port="6379" protocol="tcp"'
        v4 = 'family="ipv4" '
        for want, rich, more in (
                ("open", [v4 + port + " accept"], {}),
                ("blocked", [v4 + port + " accept"], {"family": "6"}),
                ("open", ['service name="redis" accept'], {}),
                ("blocked", ['port port="80" protocol="tcp" accept'], {}),
                ("blocked", [v4 + 'source address="9.9.9.9" accept'], {}),
                ("open", [v4 + 'source NOT address="10.0.0.0/8" accept'], {}),
                ("unknown", [v4 + 'source ipset="x" accept'], {}),
                ("unknown", [port + ' accept limit value="1/d"'], {}),
                ("unknown", ['accept limit value="1/d"'], {}),
                ("open", [port + ' log limit value="1/d" accept'], {}),
                ("open", [port + " log"], {"ports": "6379/tcp"}),
                ("blocked", [port + " drop"], {"ports": "6379/tcp"}),
                ("blocked", [port + " reject"], {"target": "ACCEPT"}),
                ("open", [port + " drop", 'priority="-5" ' + port + " accept"], {}),
                ("open", ['priority="5" ' + port + " drop"], {"ports": "6379/tcp"}),
                ("blocked", ['priority="5" ' + port + " drop"], {"target": "ACCEPT"}),
                ("unknown", ['priority="-5" ' + port + " drop", 'priority="-5" ' + port + " accept"], {}),
                ("unknown", [port + " something-new accept"], {})):
            self.assertEqual(self.look(rich, **more), want, (rich, more))


if __name__ == "__main__":
    unittest.main()
