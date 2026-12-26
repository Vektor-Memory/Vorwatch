#!/usr/bin/env python3
"""URGENT email: a file name, user name or log line that only contains an urgent kind's words does not count as
that kind, so it cannot use up the kind's cooldown and hold back the real alert."""
import os
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

RUN = r'''
set -uo pipefail
eval "$(sed -n "/^_text_hits() {/,/^}/p;/^check_urgent_and_notify() {/,/^}/p" "$1")"
send_email() { printf 'SENT %s\n%s' "$1" "$2"; }
DIR="$2"; LOG="$DIR/alerts.log"; DATE=now; EMAIL_TO=a@example.com; EMAIL_URGENT_STATE="$DIR/urgent.txt"
EMAIL_URGENT_COOLDOWN_HOURS=4; RUN_ALERTS="$3"
check_urgent_and_notify
'''


@unittest.skipIf(os.name == "nt", "needs a POSIX shell")
class Urgent(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def send(self, alerts, **env):
        r = subprocess.run(["bash", "-c", RUN, "t", os.path.join(ROOT, "bin", "vorwatch"), self.tmp.name, alerts],
                           capture_output=True, text=True, timeout=60, env=dict(os.environ, **env))
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def test_name_with_the_words_is_not_urgent(self):
        for fake in ("FILE-WATCH: added /etc/x Critical file hash changed",
                     "FILE-WATCH: added /etc/Rootkit scan", "LOG-WATCH: Log: new account created: KNOWN-BAD IP"):
            self.assertEqual(self.send(fake + "\n"), "", fake)
        real = "Critical file hash changed since baseline: < /etc/ssh/sshd_config abc - if you made the change, run: vorwatch baseline\n"
        out = self.send(real)
        self.assertIn("SENT", out)
        self.assertIn("sshd_config", out)

    def test_real_kinds_still_send(self):
        for line in ("SSH attempt in the last hour from a KNOWN-BAD IP (public blocklist): 203.0.113.7",
                     "Outbound connection to NEW IP 203.0.113.8 via process 'x' - this IP is on the public threat blocklist",
                     "Rootkit scan (rkhunter) reported: x", "3 installed package CVE(s) are on CISA's Known Exploited Vulnerabilities catalog",
                     "CERT-WATCH: a expires in 3 day(s)", "TOKEN-WATCH: b"):
            with self.subTest(line=line):
                self.tmp.cleanup()
                os.mkdir(self.tmp.name)
                self.assertIn("SENT", self.send(line + "\n"))

    def test_also_is_plain_text(self):
        self.assertIn("SENT", self.send("x HARDENING-WATCH: y\n", VORWATCH_URGENT_ALSO="HARDENING-WATCH:"))


if __name__ == "__main__":
    unittest.main()
