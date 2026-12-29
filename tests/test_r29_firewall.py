#!/usr/bin/env python3
"""nftables and firewalld rules worked out port by port. Made-up and captured command output only: no command is run and no firewall is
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


class Real(unittest.TestCase):
    """JSON captured from "nft -j list ruleset" (nftables 1.0.9, Ubuntu 24.04) in a throwaway container"""
    CASES = (
        ('set_range', 'open',
         r'''{"nftables":[{"metainfo":{"version":"1.0.9","release_name":"Old Doc Yak #3","json_schema_version":1}},{"table":{"family":"inet","name":"filter","handle":85}},{"chain":{"family":"inet","table":"filter","name":"input","handle":1,"type":"filter","hook":"input","prio":0,"policy":"drop"}},{"rule":{"family":"inet","table":"filter","chain":"input","handle":2,"expr":[{"match":{"op":"in","left":{"ct":{"key":"state"}},"right":["established","related"]}},{"accept":null}]}},{"rule":{"family":"inet","table":"filter","chain":"input","handle":3,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iif"}},"right":"lo"}},{"accept":null}]}},{"rule":{"family":"inet","table":"filter","chain":"input","handle":4,"expr":[{"match":{"op":"in","left":{"ct":{"key":"state"}},"right":"invalid"}},{"drop":null}]}},{"rule":{"family":"inet","table":"filter","chain":"input","handle":5,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}},{"accept":null}]}},{"rule":{"family":"inet","table":"filter","chain":"input","handle":7,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":{"set":[80,{"range":[6000,7000]}]}}},{"accept":null}]}}]}'''),
        ('set_ne', 'blocked',
         r'''{"nftables":[{"metainfo":{"version":"1.0.9","release_name":"Old Doc Yak #3","json_schema_version":1}},{"table":{"family":"inet","name":"filter","handle":83}},{"chain":{"family":"inet","table":"filter","name":"input","handle":1,"type":"filter","hook":"input","prio":0,"policy":"accept"}},{"rule":{"family":"inet","table":"filter","chain":"input","handle":3,"expr":[{"match":{"op":"!=","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":{"set":[80,443]}}},{"drop":null}]}}]}'''),
        ('range_ne_miss', 'blocked',
         r'''{"nftables":[{"metainfo":{"version":"1.0.9","release_name":"Old Doc Yak #3","json_schema_version":1}},{"table":{"family":"inet","name":"filter","handle":62}},{"chain":{"family":"inet","table":"filter","name":"input","handle":1,"type":"filter","hook":"input","prio":0,"policy":"accept"}},{"rule":{"family":"inet","table":"filter","chain":"input","handle":2,"expr":[{"match":{"op":"!=","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":{"range":[80,90]}}},{"drop":null}]}}]}'''),
        ('state_neg_set', 'blocked',
         r'''{"nftables":[{"metainfo":{"version":"1.0.9","release_name":"Old Doc Yak #3","json_schema_version":1}},{"table":{"family":"inet","name":"filter","handle":93}},{"chain":{"family":"inet","table":"filter","name":"input","handle":1,"type":"filter","hook":"input","prio":0,"policy":"accept"}},{"rule":{"family":"inet","table":"filter","chain":"input","handle":3,"expr":[{"match":{"op":"!=","left":{"ct":{"key":"state"}},"right":{"set":["established","related"]}}},{"drop":null}]}}]}'''),
        ('saddr_set_adj', 'blocked',
         r'''{"nftables":[{"metainfo":{"version":"1.0.9","release_name":"Old Doc Yak #3","json_schema_version":1}},{"table":{"family":"inet","name":"filter","handle":76}},{"chain":{"family":"inet","table":"filter","name":"input","handle":1,"type":"filter","hook":"input","prio":0,"policy":"drop"}},{"rule":{"family":"inet","table":"filter","chain":"input","handle":2,"expr":[{"match":{"op":"in","left":{"ct":{"key":"state"}},"right":["established","related"]}},{"accept":null}]}},{"rule":{"family":"inet","table":"filter","chain":"input","handle":3,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iif"}},"right":"lo"}},{"accept":null}]}},{"rule":{"family":"inet","table":"filter","chain":"input","handle":4,"expr":[{"match":{"op":"in","left":{"ct":{"key":"state"}},"right":"invalid"}},{"drop":null}]}},{"rule":{"family":"inet","table":"filter","chain":"input","handle":5,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}},{"accept":null}]}},{"rule":{"family":"inet","table":"filter","chain":"input","handle":7,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":{"set":[{"range":["9.9.9.1","9.9.9.3"]},{"prefix":{"addr":"10.0.0.0","len":23}}]}}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":6379}},{"accept":null}]}}]}'''),
        ('saddr_set_half', 'open',
         r'''{"nftables":[{"metainfo":{"version":"1.0.9","release_name":"Old Doc Yak #3","json_schema_version":1}},{"table":{"family":"inet","name":"filter","handle":77}},{"chain":{"family":"inet","table":"filter","name":"input","handle":1,"type":"filter","hook":"input","prio":0,"policy":"drop"}},{"rule":{"family":"inet","table":"filter","chain":"input","handle":2,"expr":[{"match":{"op":"in","left":{"ct":{"key":"state"}},"right":["established","related"]}},{"accept":null}]}},{"rule":{"family":"inet","table":"filter","chain":"input","handle":3,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iif"}},"right":"lo"}},{"accept":null}]}},{"rule":{"family":"inet","table":"filter","chain":"input","handle":4,"expr":[{"match":{"op":"in","left":{"ct":{"key":"state"}},"right":"invalid"}},{"drop":null}]}},{"rule":{"family":"inet","table":"filter","chain":"input","handle":5,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}},{"accept":null}]}},{"rule":{"family":"inet","table":"filter","chain":"input","handle":7,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":{"set":[{"prefix":{"addr":"0.0.0.0","len":0}}]}}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":6379}},{"accept":null}]}}]}'''),
        ('iifname_set_in', 'blocked',
         r'''{"nftables":[{"metainfo":{"version":"1.0.9","release_name":"Old Doc Yak #3","json_schema_version":1}},{"table":{"family":"inet","name":"filter","handle":26}},{"chain":{"family":"inet","table":"filter","name":"input","handle":1,"type":"filter","hook":"input","prio":0,"policy":"drop"}},{"rule":{"family":"inet","table":"filter","chain":"input","handle":3,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":{"set":["lo","docker0"]}}},{"accept":null}]}}]}'''),
        ('l4proto_set_th', 'open',
         r'''{"nftables":[{"metainfo":{"version":"1.0.9","release_name":"Old Doc Yak #3","json_schema_version":1}},{"table":{"family":"inet","name":"filter","handle":39}},{"chain":{"family":"inet","table":"filter","name":"input","handle":1,"type":"filter","hook":"input","prio":0,"policy":"drop"}},{"rule":{"family":"inet","table":"filter","chain":"input","handle":3,"expr":[{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":{"set":["tcp","udp"]}}},{"match":{"op":"==","left":{"payload":{"protocol":"th","field":"dport"}},"right":6379}},{"accept":null}]}}]}'''),
        ('reject_rst', 'blocked',
         r'''{"nftables":[{"metainfo":{"version":"1.0.9","release_name":"Old Doc Yak #3","json_schema_version":1}},{"table":{"family":"inet","name":"filter","handle":66}},{"chain":{"family":"inet","table":"filter","name":"input","handle":1,"type":"filter","hook":"input","prio":0,"policy":"accept"}},{"rule":{"family":"inet","table":"filter","chain":"input","handle":2,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":6379}},{"reject":{"type":"tcp reset"}}]}}]}'''),
        ('named_accept', 'unknown',
         r'''{"nftables":[{"metainfo":{"version":"1.0.9","release_name":"Old Doc Yak #3","json_schema_version":1}},{"table":{"family":"inet","name":"filter","handle":49}},{"set":{"family":"inet","name":"ports","table":"filter","type":"inet_service","handle":2,"flags":["interval"],"elem":[{"range":[6000,7000]}]}},{"chain":{"family":"inet","table":"filter","name":"input","handle":1,"type":"filter","hook":"input","prio":0,"policy":"drop"}},{"rule":{"family":"inet","table":"filter","chain":"input","handle":3,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":"@ports"}},{"accept":null}]}}]}'''),
        ('state_neg_list', 'unknown',
         r'''{"nftables":[{"metainfo":{"version":"1.0.9","release_name":"Old Doc Yak #3","json_schema_version":1}},{"table":{"family":"inet","name":"filter","handle":92}},{"chain":{"family":"inet","table":"filter","name":"input","handle":1,"type":"filter","hook":"input","prio":0,"policy":"accept"}},{"rule":{"family":"inet","table":"filter","chain":"input","handle":2,"expr":[{"match":{"op":"!","left":{"ct":{"key":"state"}},"right":["established","related"]}},{"drop":null}]}}]}'''),
        ('flags_mask', 'unknown',
         r'''{"nftables":[{"metainfo":{"version":"1.0.9","release_name":"Old Doc Yak #3","json_schema_version":1}},{"table":{"family":"inet","name":"filter","handle":14}},{"chain":{"family":"inet","table":"filter","name":"input","handle":1,"type":"filter","hook":"input","prio":0,"policy":"drop"}},{"rule":{"family":"inet","table":"filter","chain":"input","handle":2,"expr":[{"match":{"op":"==","left":{"&":[{"payload":{"protocol":"tcp","field":"flags"}},["fin","syn","rst","ack"]]},"right":"syn"}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":6379}},{"accept":null}]}}]}'''),
        ('jump_acc', 'unknown',
         r'''{"nftables":[{"metainfo":{"version":"1.0.9","release_name":"Old Doc Yak #3","json_schema_version":1}},{"table":{"family":"inet","name":"filter","handle":122}},{"chain":{"family":"inet","table":"filter","name":"mine","handle":1}},{"chain":{"family":"inet","table":"filter","name":"input","handle":2,"type":"filter","hook":"input","prio":0,"policy":"drop"}},{"rule":{"family":"inet","table":"filter","chain":"mine","handle":3,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":6379}},{"accept":null}]}},{"rule":{"family":"inet","table":"filter","chain":"input","handle":4,"expr":[{"jump":{"target":"mine"}}]}}]}'''),
    )

    def test_captured(self):
        for name, want, text in self.CASES:
            items = json.loads(text)["nftables"]
            self.assertEqual(H.nft_verdict(items, 6379, "4", {"eth0"}, True, False), want, name)

    def test_dormant_table_with_a_stray_flag_string(self):
        # the only table with a chain is dormant here, yet nft prints a table name instead of "dormant": not "blocked"
        for text in (r'''{"nftables": [{"metainfo": {"version": "1.0.9", "release_name": "Old Doc Yak #3", "json_schema_version": 1}}, {"table": {"family": "inet", "name": "t", "handle": 107, "flags": "t"}}, {"chain": {"family": "inet", "table": "t", "name": "c", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}}]}''',):
            self.assertEqual(H.nft_verdict(json.loads(text)["nftables"], 6379, "4", {"eth0"}, True, False), "unknown")


class RealFirewalld(unittest.TestCase):
    """firewall-cmd output captured from firewalld in a throwaway Rocky Linux 9 container; "open" here was also connected to
    from a second container"""
    SAME = {'--state': 'running\n', '--get-default-zone': 'public\n', '--direct --get-all-rules': '', '--direct --get-all-passthroughs': '', '--list-all-policies': 'allow-host-ipv6 (active)\n  priority: -15000\n  target: CONTINUE\n  ingress-zones: ANY\n  egress-zones: HOST\n  services: \n  ports: \n  protocols: \n  masquerade: no\n  forward-ports: \n  source-ports: \n  icmp-blocks: \n  rich rules: \n\trule family="ipv6" icmp-type name="neighbour-advertisement" accept\n\trule family="ipv6" icmp-type name="neighbour-solicitation" accept\n\trule family="ipv6" icmp-type name="router-advertisement" accept\n\trule family="ipv6" icmp-type name="redirect" accept\n\trule family="ipv6" icmp-type name="mld-listener-done" accept\n\trule family="ipv6" icmp-type name="mld-listener-query" accept\n\trule family="ipv6" icmp-type name="mld-listener-report" accept\n\trule family="ipv6" icmp-type name="mld2-listener-report" accept\n\n'}
    CASES = (
        ('default', 'blocked', {'--get-active-zones': '', '--info-zone=public': 'public\n  target: default\n  icmp-block-inversion: no\n  interfaces: \n  sources: \n  services: cockpit dhcpv6-client ssh\n  ports: \n  protocols: \n  forward: yes\n  masquerade: no\n  forward-ports: \n  source-ports: \n  icmp-blocks: \n  rich rules: \n', '--info-service=cockpit': 'cockpit\n  ports: 9090/tcp\n  protocols: \n  source-ports: \n  modules: \n  destination: \n  includes: \n  helpers: \n', '--info-service=dhcpv6-client': 'dhcpv6-client\n  ports: 546/udp\n  protocols: \n  source-ports: \n  modules: \n  destination: ipv6:fe80::/64\n  includes: \n  helpers: \n', '--info-service=ssh': 'ssh\n  ports: 22/tcp\n  protocols: \n  source-ports: \n  modules: \n  destination: \n  includes: \n  helpers: \n'}),
        ('port', 'open', {'--get-active-zones': '', '--info-zone=public': 'public\n  target: default\n  icmp-block-inversion: no\n  interfaces: \n  sources: \n  services: cockpit dhcpv6-client ssh\n  ports: 6379/tcp\n  protocols: \n  forward: yes\n  masquerade: no\n  forward-ports: \n  source-ports: \n  icmp-blocks: \n  rich rules: \n'}),
        ('range', 'open', {'--get-active-zones': '', '--info-zone=public': 'public\n  target: default\n  icmp-block-inversion: no\n  interfaces: \n  sources: \n  services: cockpit dhcpv6-client ssh\n  ports: 6000-7000/tcp\n  protocols: \n  forward: yes\n  masquerade: no\n  forward-ports: \n  source-ports: \n  icmp-blocks: \n  rich rules: \n'}),
        ('service', 'open', {'--get-active-zones': '', '--info-zone=public': 'public\n  target: default\n  icmp-block-inversion: no\n  interfaces: \n  sources: \n  services: cockpit dhcpv6-client redis ssh\n  ports: \n  protocols: \n  forward: yes\n  masquerade: no\n  forward-ports: \n  source-ports: \n  icmp-blocks: \n  rich rules: \n', '--info-service=cockpit': 'cockpit\n  ports: 9090/tcp\n  protocols: \n  source-ports: \n  modules: \n  destination: \n  includes: \n  helpers: \n', '--info-service=dhcpv6-client': 'dhcpv6-client\n  ports: 546/udp\n  protocols: \n  source-ports: \n  modules: \n  destination: ipv6:fe80::/64\n  includes: \n  helpers: \n', '--info-service=redis': 'redis\n  ports: 6379/tcp\n  protocols: \n  source-ports: \n  modules: \n  destination: \n  includes: \n  helpers: \n', '--info-service=ssh': 'ssh\n  ports: 22/tcp\n  protocols: \n  source-ports: \n  modules: \n  destination: \n  includes: \n  helpers: \n'}),
        ('z_drop', 'blocked', {'--get-active-zones': 'drop\n  interfaces: eth0\n', '--info-zone=drop': 'drop (active)\n  target: DROP\n  icmp-block-inversion: no\n  interfaces: eth0\n  sources: \n  services: \n  ports: \n  protocols: \n  forward: yes\n  masquerade: no\n  forward-ports: \n  source-ports: \n  icmp-blocks: \n  rich rules: \n'}),
        ('rich_accept', 'unknown', {'--get-active-zones': '', '--info-zone=public': 'public\n  target: default\n  icmp-block-inversion: no\n  interfaces: \n  sources: \n  services: cockpit dhcpv6-client ssh\n  ports: \n  protocols: \n  forward: yes\n  masquerade: no\n  forward-ports: \n  source-ports: \n  icmp-blocks: \n  rich rules: \n\trule family="ipv4" port port="6379" protocol="tcp" accept\n'}),
        ('svc_srcport', 'unknown', {'--get-active-zones': '', '--info-zone=public': 'public\n  target: default\n  icmp-block-inversion: no\n  interfaces: \n  sources: \n  services: cockpit dhcpv6-client s ssh\n  ports: \n  protocols: \n  forward: yes\n  masquerade: no\n  forward-ports: \n  source-ports: \n  icmp-blocks: \n  rich rules: \n', '--info-service=cockpit': 'cockpit\n  ports: 9090/tcp\n  protocols: \n  source-ports: \n  modules: \n  destination: \n  includes: \n  helpers: \n', '--info-service=dhcpv6-client': 'dhcpv6-client\n  ports: 546/udp\n  protocols: \n  source-ports: \n  modules: \n  destination: ipv6:fe80::/64\n  includes: \n  helpers: \n', '--info-service=s': 's\n  ports: \n  protocols: \n  source-ports: 1-65535/tcp\n  modules: \n  destination: \n  includes: \n  helpers: \n', '--info-service=ssh': 'ssh\n  ports: 22/tcp\n  protocols: \n  source-ports: \n  modules: \n  destination: \n  includes: \n  helpers: \n'}),
        ('src_halves', 'unknown', {'--get-active-zones': 'trusted\n  sources: 0.0.0.0/1 128.0.0.0/1\n', '--info-zone=public': 'public\n  target: default\n  icmp-block-inversion: no\n  interfaces: \n  sources: \n  services: cockpit dhcpv6-client ssh\n  ports: \n  protocols: \n  forward: yes\n  masquerade: no\n  forward-ports: \n  source-ports: \n  icmp-blocks: \n  rich rules: \n', '--info-service=cockpit': 'cockpit\n  ports: 9090/tcp\n  protocols: \n  source-ports: \n  modules: \n  destination: \n  includes: \n  helpers: \n', '--info-service=dhcpv6-client': 'dhcpv6-client\n  ports: 546/udp\n  protocols: \n  source-ports: \n  modules: \n  destination: ipv6:fe80::/64\n  includes: \n  helpers: \n', '--info-service=ssh': 'ssh\n  ports: 22/tcp\n  protocols: \n  source-ports: \n  modules: \n  destination: \n  includes: \n  helpers: \n'}),
        ('src_netmask', 'unknown', {'--get-active-zones': 'trusted\n  sources: 0.0.0.0/0.0.0.0\n', '--info-zone=public': 'public\n  target: default\n  icmp-block-inversion: no\n  interfaces: \n  sources: \n  services: cockpit dhcpv6-client ssh\n  ports: \n  protocols: \n  forward: yes\n  masquerade: no\n  forward-ports: \n  source-ports: \n  icmp-blocks: \n  rich rules: \n', '--info-service=cockpit': 'cockpit\n  ports: 9090/tcp\n  protocols: \n  source-ports: \n  modules: \n  destination: \n  includes: \n  helpers: \n', '--info-service=dhcpv6-client': 'dhcpv6-client\n  ports: 546/udp\n  protocols: \n  source-ports: \n  modules: \n  destination: ipv6:fe80::/64\n  includes: \n  helpers: \n', '--info-service=ssh': 'ssh\n  ports: 22/tcp\n  protocols: \n  source-ports: \n  modules: \n  destination: \n  includes: \n  helpers: \n'}),
        ('ipset_src', 'unknown', {'--get-active-zones': 'trusted\n  sources: ipset:all\n', '--info-zone=public': 'public\n  target: default\n  icmp-block-inversion: no\n  interfaces: \n  sources: \n  services: cockpit dhcpv6-client ssh\n  ports: \n  protocols: \n  forward: yes\n  masquerade: no\n  forward-ports: \n  source-ports: \n  icmp-blocks: \n  rich rules: \n', '--info-service=cockpit': 'cockpit\n  ports: 9090/tcp\n  protocols: \n  source-ports: \n  modules: \n  destination: \n  includes: \n  helpers: \n', '--info-service=dhcpv6-client': 'dhcpv6-client\n  ports: 546/udp\n  protocols: \n  source-ports: \n  modules: \n  destination: ipv6:fe80::/64\n  includes: \n  helpers: \n', '--info-service=ssh': 'ssh\n  ports: 22/tcp\n  protocols: \n  source-ports: \n  modules: \n  destination: \n  includes: \n  helpers: \n'}),
        ('ipset_drop', 'open', {'--get-active-zones': 'drop\n  sources: ipset:bad\n', '--info-zone=public': 'public\n  target: default\n  icmp-block-inversion: no\n  interfaces: \n  sources: \n  services: cockpit dhcpv6-client ssh\n  ports: 6379/tcp\n  protocols: \n  forward: yes\n  masquerade: no\n  forward-ports: \n  source-ports: \n  icmp-blocks: \n  rich rules: \n'}),
    )

    def test_captured(self):
        saved = H.run
        self.addCleanup(setattr, H, "run", saved)
        for name, want, rec in self.CASES:
            out = dict(self.SAME, **rec)
            H.run = lambda *a: out.get(" ".join(a[1:]), False)
            self.assertEqual(H.Firewalld().port(6379, {"eth0"}), want, name)


if __name__ == "__main__":
    unittest.main()
