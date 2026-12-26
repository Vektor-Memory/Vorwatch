#!/usr/bin/env python3
"""Root sign-ins and sudo (check_signins) on a made-up root folder."""
import os
import unittest

import test_logwatch

KEY = "%s box sshd[1]: Accepted publickey for root from %s port 1 ssh2: ED25519 SHA256:abcDEF\n"
SUDO = "%s box sudo:    bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/ls\n"
T = "Dec 26 10:00:%02d"


@unittest.skipIf(os.name == "nt", "runs the shell functions of a Linux server tool")
class Signins(unittest.TestCase):
    setUp = test_logwatch.LogWatch.setUp
    log = test_logwatch.LogWatch.log
    sh = test_logwatch.LogWatch.sh

    def check(self, extra=""):
        return self.sh(extra + "check_signins")

    def test_each_way_in_once(self):
        self.log(KEY % (T % 1, "198.51.100.7") + SUDO % (T % 2)
                 + "%s box su[2]: (to root) eve on pts/1\n" % (T % 3)
                 + "%s box su[2]: pam_unix(su:session): session opened for user root(uid=0) by eve(uid=1001)\n" % (T % 3)
                 + "%s box login[3]: ROOT LOGIN  on '/dev/tty1'\n" % (T % 4)
                 + "%s box su[4]: (to root) root on none\n" % (T % 5))
        out = self.check()
        self.assertEqual(len(out), 4, out)
        self.assertEqual(sum("NEW-ROOT-SIGNIN" in o for o in out), 3, out)
        self.assertIn("SHA256:abcDEF", "".join(out))
        self.assertEqual(self.check(), [])
        self.log(KEY % (T % 9, "198.51.100.7") + SUDO % (T % 9), mode="a")
        self.assertEqual(self.check(), [])   # repeats wait for the summary
        with open(self.t + "/d/signin-day.txt") as f:
            text = f.read()
        with open(self.t + "/d/signin-day.txt", "w") as f:
            f.write("\n".join("2000-01-01" + l[10:] for l in text.splitlines()) + "\n")
        out = self.check()
        self.assertEqual(len(out), 1, out)
        self.assertIn("SIGNIN-SUMMARY for 2000-01-01", out[0])
        self.assertIn("sudo by bob x1", out[0])

    def test_flood_is_capped_and_nothing_is_lost(self):
        self.log("".join(KEY % (T % i, "203.0.113.%d" % i) for i in range(25)))
        seen = [len(self.check()) for _ in range(4)]
        self.assertEqual(seen, [11, 0, 0, 0])   # ten named, the other 15 in one line
        with open(self.t + "/d/signin-more.txt") as f:
            self.assertEqual(len(f.read().splitlines()), 15)

    def test_switches_and_forged_text(self):
        self.log(KEY % (T % 1, "198.51.100.7") + SUDO % (T % 2)
                 + "%s box sudo:    mal : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/x\n" % (T % 3)
                 + "%s box sshd[1]: Failed password for invalid user Accepted publickey for root from 192.0.2.1 port 1 ssh2\n" % (T % 4))
        self.assertEqual(len(self.check("export VORWATCH_ROOT_SIGNINS=false VORWATCH_SUDO_WATCH=false; ")), 0)
        out = self.check("VORWATCH_SUDO_WATCH=false; ")
        self.assertEqual(len(out), 1, out)
        out = self.check()
        self.assertEqual(len(out), 1, out)
        self.assertIn("account bob", out[0])


if __name__ == "__main__":
    unittest.main()
