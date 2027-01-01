#!/usr/bin/env python3
"""round 31, part xa: an iptables match whose option takes no value or two (-m set --match-set NAME src, -m recent --set)
hid the rule's ACCEPT, so `vorwatch exposed` said blocked; curl --proxy-user/-U and mosquitto_passwd -b kept their
password; Rust's escape heuristic took regex::escape and shell quoters for HTML escaping.
Made-up command output and text only: no command is run, no firewall is touched, nothing is sent."""
import os
import subprocess
import sys
import tempfile
import unittest
from importlib.machinery import SourceFileLoader

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
H = SourceFileLoader("ha_r31xa", os.path.join(BIN, "vorwatch-hostaudit")).load_module()
C = SourceFileLoader("vwc_r31xa", os.path.join(BIN, "vorwatch-cloud")).load_module()

UFW = ("Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\nNew profiles: skip\n\n"
       "To                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW IN    Anywhere\n")


def verdict(rules, ufw):
    out = {"ss": 'LISTEN 0 128 0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=5,fd=6))\n',
           "ip": "2: eth0    inet 8.8.4.4/24 scope global eth0\n", "ufw": UFW if ufw else None,
           "iptables": rules, "ip6tables": "", "nft": None, "docker": None}
    saved = H.run, H.command_of, H.web_panels
    H.run, H.command_of, H.web_panels = (lambda *a: out.get(a[0])), (lambda pid: ""), (lambda root, **k: {})
    try:
        finds, unread, _ = H.exposed()
    finally:
        H.run, H.command_of, H.web_panels = saved
    return "open" if finds else "unknown" if unread else "blocked"


@unittest.skipUnless(hasattr(os, "geteuid"), "the host audit reads a Linux firewall")
class Firewall(unittest.TestCase):
    def test_two_value_match_not_blocked(self):
        rules = "-P INPUT DROP\n-A INPUT -p tcp -m tcp --dport 6379 -m set ! --match-set badguys src -j ACCEPT\n"
        for ufw in (False, True):
            self.assertNotEqual(verdict(rules, ufw), "blocked", ufw)

    def test_no_value_flag_not_blocked(self):
        rules = "-P INPUT DROP\n-A INPUT -p tcp -m tcp --dport 6379 -m physdev --physdev-is-in -j ACCEPT\n"
        for ufw in (False, True):
            self.assertNotEqual(verdict(rules, ufw), "blocked", ufw)

    def test_plain_rules_unchanged(self):
        self.assertEqual(verdict("-P INPUT DROP\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n", False), "blocked")
        self.assertEqual(verdict("-P INPUT DROP\n-A INPUT -p tcp -m tcp --dport 6379 -j ACCEPT\n", False), "open")
        self.assertEqual(verdict("-P INPUT DROP\n-A INPUT -p tcp -m tcp --dport 6379 -j ACCEPT\n", True), "open")
        self.assertEqual(verdict("-P INPUT ACCEPT\n-A INPUT -p tcp -m tcp --dport 6379 -j DROP\n", False), "blocked")


class Redaction(unittest.TestCase):
    LINES = ("curl -U bob:Fak3Xa01 -x http://127.0.0.1:8080 http://127.0.0.1",
             "curl -Ubob:Fak3Xa02 -x http://127.0.0.1:8080 http://127.0.0.1",
             "curl --proxy-user bob:Fak3Xa03 -x http://127.0.0.1:8080 http://127.0.0.1",
             "curl --proxy-user=bob:Fak3Xa04 http://127.0.0.1",
             "curl -#u bob:Fak3Xa05 http://127.0.0.1",
             "curl -Ou bob:Fak3Xa06 http://127.0.0.1",
             "mosquitto_passwd -b /etc/mosquitto/passwd sensor Fak3Xa07")

    def test_masked(self):
        for line in self.LINES:
            for f in (C.redact_secrets, C.redact):
                self.assertNotIn("Fak3Xa", f(line), (f.__name__, line))

    def test_not_over_masked(self):
        for line in ("docker run -u 1000:1000 img", "curl -o out.txt http://127.0.0.1/a:b"):
            self.assertEqual(C.redact_secrets(line), line)


class RustEscape(unittest.TestCase):
    SRC = ('use axum::{extract::Query, response::Html};\nuse std::collections::HashMap;\n'
           'async fn h1(Query(q): Query<HashMap<String, String>>) -> Html<String> {\n'
           '    let name = q.get("name").cloned().unwrap_or_default();\n'
           '    Html(format!("<p>{}</p>", regex::escape(&name)))\n}\n'
           'async fn h2(Query(q): Query<HashMap<String, String>>) -> Html<String> {\n'
           '    let name = q.get("name").cloned().unwrap_or_default();\n'
           '    Html(format!("<p>{}</p>", html_escape::encode_text(&name)))\n}\n')

    def test_regex_escape_is_no_html_escape(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.rs")
            with open(path, "w") as f:
                f.write(self.SRC)
            out = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-rsflow"), path],
                                 capture_output=True, text=True, timeout=120).stdout
        self.assertIn("a.rs:5\txss", out)
        self.assertNotIn("a.rs:9\t", out)


if __name__ == "__main__":
    unittest.main()
