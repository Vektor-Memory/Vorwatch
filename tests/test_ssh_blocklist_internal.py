#!/usr/bin/env python3
"""A public blocklist holds the loopback and private ranges: an SSH attempt from them is not "KNOWN-BAD IP"."""
import os
import subprocess
import unittest

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch")
SCRIPT = r'''eval "$(sed '/^case "${1:-help}" in$/,$d' "$0")"
sudo() { for ip in 127.0.0.1 10.1.2.3 192.168.1.9 100.70.0.1 203.0.113.9; do echo "Failed password for x from $ip port 22 ssh2"; done; }
ip_in_blocklist() { return 0; }
ip_in_trusted() { return 1; }
_once_per_day() { return 0; }
alert() { echo "$*"; }
check_recent_auth_against_blocklist
'''


@unittest.skipIf(os.name == "nt", "needs a POSIX shell")
class InternalSources(unittest.TestCase):
    def test_only_the_outside_address_alerts(self):
        r = subprocess.run(["bash", "-c", SCRIPT, BIN], capture_output=True, text=True, timeout=120,
                           env=dict(os.environ, VORWATCH_CONFIG="/nonexistent"))
        self.assertEqual(r.stdout.split(), "SSH attempt in the last hour from a KNOWN-BAD IP (public blocklist): 203.0.113.9".split(), r.stderr)


if __name__ == "__main__":
    unittest.main()
