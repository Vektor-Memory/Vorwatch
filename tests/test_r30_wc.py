#!/usr/bin/env python3
"""round 30, part wc: ufw's status hides ACCEPT rules put straight into iptables; a SonarQube token in a fix-pr diff.
Made-up command output and files only: no command is run, no firewall is touched, nothing is sent."""
import os
import sys
import unittest
from importlib.machinery import SourceFileLoader

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
H = SourceFileLoader("ha_r30wc", os.path.join(BIN, "vorwatch-hostaudit")).load_module()

UFW = ("Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\nNew profiles: skip\n\n"
       "To                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW IN    Anywhere\n%s")
# iptables -S as ufw 0.36 writes it on Ubuntu (trimmed to the input side), 22/tcp allowed
RULES = """-P INPUT DROP
-P FORWARD DROP
-P OUTPUT ACCEPT
-N ufw-after-input
-N ufw-after-logging-input
-N ufw-before-input
-N ufw-before-logging-input
-N ufw-logging-deny
-N ufw-not-local
-N ufw-reject-input
-N ufw-skip-to-policy-input
-N ufw-track-input
-N ufw-user-input
-N ufw-user-limit
-N ufw-user-limit-accept
%(top)s-A INPUT -j ufw-before-logging-input
-A INPUT -j ufw-before-input
-A INPUT -j ufw-after-input
-A INPUT -j ufw-after-logging-input
-A INPUT -j ufw-reject-input
-A INPUT -j ufw-track-input
-A ufw-after-input -p udp -m udp --dport 137 -j ufw-skip-to-policy-input
-A ufw-after-input -p tcp -m tcp --dport 139 -j ufw-skip-to-policy-input
-A ufw-after-input -p tcp -m tcp --dport 445 -j ufw-skip-to-policy-input
-A ufw-after-input -m addrtype --dst-type BROADCAST -j ufw-skip-to-policy-input
-A ufw-after-logging-input -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW BLOCK] "
-A ufw-before-input -i lo -j ACCEPT
-A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw-before-input -m conntrack --ctstate INVALID -j ufw-logging-deny
-A ufw-before-input -m conntrack --ctstate INVALID -j DROP
-A ufw-before-input -p icmp -m icmp --icmp-type 8 -j ACCEPT
-A ufw-before-input -p udp -m udp --sport 67 --dport 68 -j ACCEPT
%(before)s-A ufw-before-input -j ufw-not-local
-A ufw-before-input -d 224.0.0.251/32 -p udp -m udp --dport 5353 -j ACCEPT
-A ufw-before-input -j ufw-user-input
-A ufw-logging-deny -m conntrack --ctstate INVALID -m limit --limit 3/min --limit-burst 10 -j RETURN
-A ufw-logging-deny -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW BLOCK] "
-A ufw-not-local -m addrtype --dst-type LOCAL -j RETURN
-A ufw-not-local -m addrtype --dst-type MULTICAST -j RETURN
-A ufw-not-local -m addrtype --dst-type BROADCAST -j RETURN
-A ufw-not-local -m limit --limit 3/min --limit-burst 10 -j ufw-logging-deny
-A ufw-not-local -j DROP
-A ufw-skip-to-policy-input -j DROP
-A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT
%(user)s-A ufw-user-limit -j REJECT --reject-with icmp-port-unreachable
-A ufw-user-limit-accept -j ACCEPT
"""


def rules(top="", before="", user=""):
    return RULES % {"top": top, "before": before, "user": user}


class UfwHidesRawRules(unittest.TestCase):
    def setUp(self):
        saved = {n: getattr(H, n) for n in ("run", "command_of", "web_panels")}
        self.addCleanup(lambda: [setattr(H, k, v) for k, v in saved.items()])
        if not hasattr(os, "geteuid"):
            os.geteuid = lambda: 0
            self.addCleanup(delattr, os, "geteuid")

    def look(self, ipt, ufw_rule="", port=6379):
        ss = 'LISTEN 0 128 0.0.0.0:%d 0.0.0.0:* users:(("redis-server",pid=5,fd=6))\n' % port
        H.run = lambda *a: {"ss": ss, "ip": "2: eth0    inet 8.8.4.4/24 scope global eth0\n", "ufw": UFW % ufw_rule,
                            "iptables": ipt, "ip6tables": ipt, "nft": "", "docker": None}[a[0]]
        H.command_of, H.web_panels = (lambda pid: ""), (lambda root, **k: {})
        finds, unread, _ = H.exposed()
        return "open" if finds else "unknown" if unread else "blocked"

    def test_ufw_alone_still_decides(self):
        self.assertEqual(self.look(rules()), "blocked")
        self.assertEqual(self.look(rules(user="-A ufw-user-input -p tcp -m tcp --dport 6379 -j ACCEPT\n"),
                                   "6379/tcp                   ALLOW IN    Anywhere\n"), "open")
        self.assertEqual(self.look(rules(user="-A ufw-user-input -s 10.0.0.0/8 -p tcp -m tcp --dport 6379 -j ACCEPT\n"),
                                   "6379/tcp                   ALLOW IN    10.0.0.0/8\n"), "blocked")
        self.assertEqual(self.look(False), "unknown")      # rule list not readable: ufw's word alone is not enough

    def test_accept_ufw_status_does_not_show(self):
        accept = "-A INPUT -p tcp -m tcp --dport 6379 -j ACCEPT\n"
        self.assertEqual(self.look(rules(top=accept)), "open")
        self.assertEqual(self.look(rules(before="-A ufw-before-input -p tcp -m tcp --dport 6379 -j ACCEPT\n")), "open")
        self.assertEqual(self.look(rules(top="-A INPUT -p tcp -m tcp --dport 6000:7000 -m geoip --src-cc DE -j ACCEPT\n")), "unknown")
        self.assertEqual(self.look(rules(top="-A INPUT -s 10.0.0.0/8 -p tcp -m tcp --dport 6379 -j ACCEPT\n")), "blocked")
        # nothing drops it: ufw with IPV6=no, or chains flushed behind ufw's back
        self.assertEqual(self.look("-P INPUT ACCEPT\n"), "unknown")
        # a ufw DENY above the raw ACCEPT still wins
        self.assertEqual(self.look(rules(top="-A INPUT -p tcp -m tcp --dport 6379 -j DROP\n" + accept)), "blocked")


class FixPrDiff(unittest.TestCase):
    def test_sonarqube_token_beside_a_changed_version_is_masked(self):
        pr = SourceFileLoader("fx_r30wc", os.path.join(BIN, "vorwatch-fixpr")).load_module()
        token = "squ_" + "0123456789abcdef" * 2 + "01234567"
        old = ("<project>\n  <properties>\n    <sonar.login>%s</sonar.login>\n    <jackson.version>2.9.10</jackson.version>\n"
               "  </properties>\n  <dependencies>\n    <dependency>\n      <groupId>com.fasterxml.jackson.core</groupId>\n"
               "      <artifactId>jackson-databind</artifactId>\n      <version>${jackson.version}</version>\n    </dependency>\n"
               "  </dependencies>\n</project>\n" % token)
        new = pr.edit_pom({"pom.xml": old}.get, "pom.xml", "com.fasterxml.jackson.core:jackson-databind", "2.9.10", "2.12.7", None)["pom.xml"]
        shown = "\n".join(pr.diff_lines({"pom.xml": (old, new)}))
        self.assertIn("+    <jackson.version>2.12.7</jackson.version>", shown)
        self.assertNotIn(token[4:], shown)
        for t in ("sqp_" + "a" * 40, "sqa_" + "b" * 40):
            self.assertNotIn(t[4:], pr.vwc.redact_secrets("x " + t))
        self.assertEqual(pr.vwc.redact_secrets("squash_merge sq_1"), "squash_merge sq_1")


if __name__ == "__main__":
    unittest.main()
