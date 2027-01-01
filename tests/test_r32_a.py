#!/usr/bin/env python3
"""round 32, part a: iptables rules are read as tokens and what is not known gives "unknown"; jsflow looks for the content
type once per file; phpflow lists a capped number of stored-value XSS lines per file. Made-up text only, nothing is run."""
import os
import subprocess
import sys
import tempfile
import time
import unittest
from importlib.machinery import SourceFileLoader

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
H = SourceFileLoader("ha_r32a", os.path.join(BIN, "vorwatch-hostaudit")).load_module()
J = SourceFileLoader("js_r32a", os.path.join(BIN, "vorwatch-jsflow")).load_module()
P = SourceFileLoader("php_r32a", os.path.join(BIN, "vorwatch-phpflow")).load_module()

PORT = "-p tcp -m tcp --dport 6379 "


def verdict(rule, policy="DROP"):
    target = "ACCEPT" if policy == "DROP" else "DROP"
    chains = H.tables_rules("-P INPUT %s\n-A INPUT %s -j %s\n" % (policy, rule, target))[1]
    doubt = set()
    got = H.walk(chains, "INPUT", 6379, 6379, False, doubt)
    return H.settled("DROP" if (got or policy) != "ACCEPT" else "ACCEPT", doubt)


class Firewall(unittest.TestCase):
    def test_unknown_never_blocked(self):
        for rule in (PORT + "-m new --flag", PORT + "-m new --two a b", PORT + "-m new ! --two a b", PORT + "--zzz",
                     PORT + "! -f", PORT + "-m conntrack --ctstate DNAT", PORT + "-m conntrack ! --ctstate DNAT",
                     PORT + "! -i eth1", PORT + "! -s 8.0.0.0/8", PORT + '-m comment --comment "unclosed',
                     PORT + "-m set ! --match-set bad src"):
            self.assertNotEqual(verdict(rule), "blocked", rule)

    def test_negation(self):
        self.assertEqual(verdict(PORT + "! -s 10.0.0.0/8"), "open")
        self.assertEqual(verdict(PORT + "! -i lo"), "open")
        self.assertEqual(verdict("-p tcp -m tcp ! --dport 6379"), "blocked")
        self.assertEqual(verdict("! -p tcp"), "blocked")
        self.assertEqual(verdict(PORT + "! -s 10.0.0.0/8", "ACCEPT"), "blocked")

    def test_known_rules(self):
        self.assertEqual(verdict("-p tcp -m tcp --dport 22"), "blocked")
        self.assertEqual(verdict(PORT + '-m comment --comment "-j DROP"'), "open")
        self.assertEqual(verdict("-p udp -m new --flag"), "blocked")
        self.assertEqual(verdict("-m conntrack --ctstate RELATED,ESTABLISHED"), "blocked")


class Speed(unittest.TestCase):
    def test_many_responses(self):
        src = "const app = require('express')();\n" + "".join(
            "app.get('/a%d', (req, res) => { res.send('<p>' + req.query.q + '</p>'); });\n" % i for i in range(3200))
        start = time.time()
        found = list(J.check_file("a.js", src))
        self.assertLess(time.time() - start, 12)
        self.assertGreater(len(found), 2000)     # every one found, up to the reader's own limit

    def test_content_type_still_counts(self):
        src = ("const app = require('express')();\napp.get('/a', (req, res) => { res.type('text/plain'); "
               "res.send('<p>' + req.query.q); res.send('<p>' + req.query.q); });\n")
        self.assertFalse([x for x in J.check_file("a.js", src) if "xss" in str(x)])


class Stored(unittest.TestCase):
    SRC = "<?php $rows = $pdo->query('select * from t')->fetchAll(); foreach ($rows as $r): ?>\n" + \
        "<td><?= $r['name'] ?></td>\n" * 500 + "<?php endforeach; ?>\n"

    def test_capped_and_said(self):
        del P.LEFT_OUT[:]
        self.assertEqual(len([x for x in P.scan_text(self.SRC) if x[0] == "xss-maybe"]), P.MAX_STORED)
        self.assertEqual(P.LEFT_OUT, [500 - P.MAX_STORED])
        flow = P.Flow(P.Project(None))
        self.assertEqual(len(flow.scan_file("t.php", self.SRC)), P.MAX_STORED)
        self.assertIn("%d more stored-value" % (500 - P.MAX_STORED), flow.short())

    def test_command_says_it(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "t.php"), "w") as f:
                f.write(self.SRC)
            r = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-phpflow"), d], capture_output=True, text=True, timeout=120)
        self.assertEqual(len(r.stdout.splitlines()), P.MAX_STORED)
        self.assertIn("left out", r.stderr)


class Queued(unittest.TestCase):
    def test_a_queue_target_is_not_blocked(self):
        for target in ("NFQUEUE", "QUEUE"):
            doubt = set()
            chains = {"INPUT": [["-p", "tcp", "-j", target]]}
            sys.modules[__name__].H.walk(chains, "INPUT", 6379, True, False, doubt)
            self.assertEqual(sys.modules[__name__].H.settled("DROP", doubt), "unknown")


class Again(unittest.TestCase):
    def test_capped_lines_are_not_listed_by_the_markup_check(self):
        mod = SourceFileLoader("cm_r32a", os.path.join(BIN, "vorwatch-coderules-more")).load_module()
        rows = "".join("<td><?php echo $row['c%d']; ?></td>\n" % i for i in range(100))
        text = "<?php $row = mysqli_fetch_assoc($r); htmlspecialchars($t); ?>\n" + rows
        with tempfile.TemporaryDirectory() as root:
            path = os.path.join(root, "a.php")
            with open(path, "w") as f:
                f.write(text)
            got = mod.Followed("phpflow").raw(root, path, text, [])
        stored = [x for x in got if x[2] == "xss-maybe"]
        self.assertEqual(len(stored), 20, got[:3])
        self.assertEqual([x for x in got if x[2] == "markup-xss-maybe"], [])


if __name__ == "__main__":
    unittest.main()
