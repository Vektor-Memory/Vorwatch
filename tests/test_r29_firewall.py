#!/usr/bin/env python3
"""nftables and firewalld rules worked out port by port. Made-up command output only: no command is run and no firewall is
touched."""
import json
import os
import sys
import unittest
from importlib.machinery import SourceFileLoader

sys.dont_write_bytecode = True
H = SourceFileLoader("ha_r29", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-hostaudit")).load_module()
ADDR = "2: eth0    inet 8.8.4.4/24 scope global eth0\n"
SS = 'LISTEN 0 128 0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=5,fd=6))\n'


def match(left, right, op="=="):
    return {"match": {"op": op, "left": left, "right": right}}


def field(proto, name):
    return {"payload": {"protocol": proto, "field": name}}


DPORT, SADDR = field("tcp", "dport"), field("ip", "saddr")
STATE, IIF = {"ct": {"key": "state"}}, {"meta": {"key": "iifname"}}
ACCEPT, DROP = {"accept": None}, {"drop": None}
LAN = {"prefix": {"addr": "10.0.0.0", "len": 8}}
BASE = [[match(STATE, ["established", "related"], "in"), ACCEPT], [match(IIF, "lo"), ACCEPT],
        [match(STATE, "invalid", "in"), DROP], [match(DPORT, 22), ACCEPT]]


def ruleset(policy, rules, table="filter", family="inet", hook="input", name="input"):
    items = [{"metainfo": {}}, {"table": {"family": family, "name": table}},
             {"chain": {"family": family, "table": table, "name": name, "type": "filter", "hook": hook, "policy": policy}}]
    items += [{"rule": {"family": family, "table": table, "chain": name, "expr": e}} for e in rules]
    return json.dumps({"nftables": items})


def zone(**changed):
    f = dict(target="default", services="ssh", ports="", protocols="", forward_ports="", source_ports="", rich="")
    f.update(changed)
    return ("public (active)\n  target: %(target)s\n  interfaces: eth0\n  sources: \n  services: %(services)s\n  ports: %(ports)s\n"
            "  protocols: %(protocols)s\n  forward-ports: %(forward_ports)s\n  source-ports: %(source_ports)s\n  rich rules: %(rich)s\n" % f)


POLICY = ('allow-host-ipv6 (active)\n  priority: -15000\n  target: CONTINUE\n  ingress-zones: ANY\n  egress-zones: HOST\n  services: \n'
          '  ports: \n  rich rules: \n\trule family="ipv6" icmp-type name="neighbour-advertisement" accept\n')
FIREWALLD = json.dumps({"nftables": [{"table": {"family": "inet", "name": "firewalld"}},
                                     {"chain": {"family": "inet", "table": "firewalld", "name": "filter_INPUT", "type": "filter",
                                                "hook": "input", "policy": "accept"}},
                                     {"rule": {"family": "inet", "table": "firewalld", "chain": "filter_INPUT",
                                               "expr": [{"jump": {"target": "filter_INPUT_ZONES"}}]}}]})


class Rules(unittest.TestCase):
    def setUp(self):
        saved = {n: getattr(H, n) for n in ("run", "command_of", "web_panels")}
        self.addCleanup(lambda: [setattr(H, k, v) for k, v in saved.items()])
        if not hasattr(os, "geteuid"):
            os.geteuid = lambda: 0
            self.addCleanup(delattr, os, "geteuid")

    def look(self, nft, cmd=None, ipt="-P INPUT ACCEPT\n"):
        """open, blocked or unknown for Redis on 6379"""
        asked = []

        def fake(*args):
            if args[0] == "firewall-cmd":
                asked.append(args[1:])
                return cmd.get(" ".join(args[1:]), False)
            return {"ss": SS, "ip": ADDR, "ufw": None, "iptables": ipt, "ip6tables": ipt, "nft": nft, "docker": None}[args[0]]
        H.run, H.command_of, H.web_panels = fake, lambda pid: "", lambda root, **k: {}
        finds, unread, _ = H.exposed()
        for a in asked:     # reading only
            self.assertRegex(" ".join(a), r"^(--state|--get-[\w-]+|--info-(zone|service)=\S+|--list-all-policies|--direct --get-all-\w+)$")
        return "open" if finds else "unknown" if unread else "blocked"

    def test_native_rules(self):
        for policy, rules, want in (
                ("drop", BASE, "blocked"),
                ("drop", BASE + [[match(DPORT, 6379), ACCEPT]], "open"),
                ("drop", BASE + [[match(DPORT, {"range": [6000, 7000]}), {"counter": {}}, ACCEPT]], "open"),
                ("drop", BASE + [[match(SADDR, LAN), match(DPORT, 6379), ACCEPT]], "blocked"),
                ("accept", [[match(DPORT, 6379), DROP]], "blocked"),
                ("accept", [[match(DPORT, 6379), {"reject": None}]], "blocked"),
                ("accept", [[match(SADDR, LAN, "!="), match(DPORT, 6379), DROP]], "blocked"),
                ("accept", [[match(SADDR, "9.9.9.9"), DROP]], "open"),
                ("accept", [[match(field("udp", "dport"), 6379), DROP]], "open"),
                ("accept", [], "open"),
                # not fully understood
                ("drop", BASE + [[{"jump": {"target": "mine"}}]], "unknown"),
                ("accept", [[{"goto": {"target": "mine"}}]], "unknown"),
                ("accept", [[match(SADDR, "@bad"), DROP]], "unknown"),
                ("drop", BASE + [[{"vmap": {"key": DPORT, "data": "@m"}}]], "unknown"),
                ("accept", [[match({"fib": {}}, "local"), DROP]], "unknown"),
                ("drop", BASE + [[{"xt": None}]], "unknown"),
                ("drop", BASE + [[match(DPORT, 6379), {"limit": {"rate": 5}}, ACCEPT]], "unknown"),
                ("drop", BASE + [[{"jump": {"target": "DOCKER-USER"}}]], "unknown")):
            self.assertEqual(self.look(ruleset(policy, rules)), want, (policy, rules[-1:]))

    def test_anonymous_sets(self):
        def of(*items):
            return {"set": list(items)}
        proto = {"meta": {"key": "l4proto"}}
        wide = {"prefix": {"addr": "0.0.0.0", "len": 0}}
        for policy, rules, want in (
                ("drop", BASE + [[match(DPORT, of(80, 6379)), ACCEPT]], "open"),
                ("drop", BASE + [[match(DPORT, of(80, 443)), ACCEPT]], "blocked"),
                ("drop", BASE + [[match(DPORT, of(80, {"range": [6000, 7000]})), ACCEPT]], "open"),
                ("accept", [[match(DPORT, of(80, 6379)), DROP]], "blocked"),
                ("accept", [[match(DPORT, of(80, 443), "!="), DROP]], "blocked"),
                ("accept", [[match(DPORT, of(80, 6379), "!="), DROP]], "open"),
                ("accept", [[match(field("udp", "dport"), of(80, 6379), "!="), DROP]], "open"),
                ("drop", [[match(STATE, of("established", "related")), ACCEPT]], "blocked"),
                ("drop", [[match(STATE, of("established", "new"), "in"), ACCEPT]], "open"),
                ("drop", [[match(proto, of("tcp", "udp")), match(field("th", "dport"), 6379), ACCEPT]], "open"),
                ("drop", [[match(IIF, of("lo", "eth0")), ACCEPT]], "open"),
                ("drop", [[match(IIF, of("lo", "docker0")), ACCEPT]], "blocked"),
                ("drop", [[match(SADDR, of(LAN, "9.9.9.9", {"range": ["9.9.9.1", "9.9.9.5"]})), ACCEPT]], "blocked"),
                ("drop", [[match(SADDR, of(LAN, wide)), ACCEPT]], "open"),
                ("accept", [[match(SADDR, of(LAN), "!="), DROP]], "blocked"),
                # named sets, maps and anything not known
                ("accept", [[match(DPORT, "@ports"), DROP]], "unknown"),
                ("accept", [[match(STATE, "@states"), DROP]], "unknown"),
                ("accept", [[match(DPORT, of(6379, "@ports")), DROP]], "unknown"),
                ("accept", [[match(DPORT, of(6379, "redis")), DROP]], "unknown"),
                ("accept", [[match(DPORT, of(6379, {"elem": {"val": 80}})), DROP]], "unknown"),
                ("accept", [[match(DPORT, of()), DROP]], "unknown"),
                ("accept", [[match(STATE, of("odd")), DROP]], "unknown"),
                ("accept", [[match(SADDR, of("@bad")), DROP]], "unknown"),
                ("accept", [[match(SADDR, of({"range": ["1.0.0.0", "200.0.0.0"]})), DROP]], "unknown"),
                ("accept", [[match(IIF, of("eth9")), DROP]], "unknown"),
                ("accept", [[match({"concat": [SADDR, DPORT]}, of({"concat": ["9.9.9.9", 80]})), DROP]], "unknown")):
            self.assertEqual(self.look(ruleset(policy, rules)), want, (policy, rules[-1]))

    def test_a_drop_in_any_chain_and_other_hooks(self):
        two = json.loads(ruleset("accept", []))["nftables"] + json.loads(ruleset("drop", BASE, table="mine"))["nftables"]
        self.assertEqual(self.look(json.dumps({"nftables": two})), "blocked")
        self.assertEqual(self.look(ruleset("accept", [[match(DPORT, 6379), DROP]], hook="prerouting")), "unknown")
        # a hand-written table that happens to be called "ip filter" is read; iptables' own chains are judged from iptables
        self.assertEqual(self.look(ruleset("drop", [], family="ip")), "blocked")
        self.assertEqual(self.look(ruleset("drop", [], family="ip", name="INPUT")), "open")

    def test_firewalld(self):
        def cmd(z, **changed):
            out = {"--state": "running\n", "--get-default-zone": "public\n", "--get-active-zones": "public\n  interfaces: eth0\n",
                   "--direct --get-all-rules": "", "--direct --get-all-passthroughs": "", "--list-all-policies": POLICY,
                   "--info-zone=public": z, "--info-service=ssh": "ssh\n  ports: 22/tcp\n  protocols: \n  includes: \n",
                   "--info-service=redis": "redis\n  ports: 6379/tcp\n  protocols: \n  includes: \n"}
            out.update(changed)
            return out
        for z, want in ((zone(), "blocked"), (zone(target="DROP"), "blocked"), (zone(target="ACCEPT"), "open"),
                        (zone(ports="6379/tcp"), "open"), (zone(ports="6000-7000/tcp"), "open"), (zone(ports="6379/udp"), "blocked"),
                        (zone(services="ssh redis"), "open"), (zone(services="ssh gone"), "unknown"),
                        (zone(rich='\n\trule family="ipv4" port port="80" protocol="tcp" accept'), "unknown"),
                        (zone(forward_ports="\n\tport=80:proto=tcp:toport=6379:toaddr="), "unknown"), (zone(protocols="tcp"), "unknown")):
            self.assertEqual(self.look(FIREWALLD, cmd(z)), want, z)
        for key, value in (("--state", False), ("--direct --get-all-rules", "ipv4 filter INPUT 0 -j ACCEPT\n"),
                           ("--list-all-policies", "x (active)\n  target: ACCEPT\n  egress-zones: HOST\n"), ("--info-zone=public", False)):
            self.assertEqual(self.look(FIREWALLD, cmd(zone(), **{key: value})), "unknown", key)

    def test_unreadable_is_not_closed(self):
        self.assertEqual(self.look(False), "unknown")
        self.assertEqual(self.look('{"nftables": [{"chain": {"hook": "input", "family": "inet", "policy": "drop"}}, {"rule": 5}]}'), "unknown")


if __name__ == "__main__":
    unittest.main()
