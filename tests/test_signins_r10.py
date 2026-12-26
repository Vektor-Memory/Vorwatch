#!/usr/bin/env python3
"""Root sign-ins and first sudo (round 10): Alpine (busybox syslogd, su, login, doas), pkexec, doas, run0, su with
no login name, empty-password SSH, forged lines that bury a real sign-in, and the urgent email for a root
password sign-in."""
import os
import subprocess
import unittest

import test_signins
import test_urgentmatch

FP = "SHA256:" + "made" + "up01"
T = "Dec 26 10:00:%02d"


def key(i, ip):
    return "%s box sshd[1]: Accepted publickey for root from %s port 1 ssh2: ED25519 %s\n" % (T % (i % 60), ip, FP)


@unittest.skipIf(os.name == "nt", "runs the shell functions of a Linux server tool")
class SigninsR10(unittest.TestCase):
    setUp = test_signins.Signins.setUp
    log = test_signins.Signins.log
    sh = test_signins.Signins.sh
    check = test_signins.Signins.check

    def one(self, text, name="auth.log"):
        self.log(text, name=name)
        return self.check()

    def test_alpine_busybox(self):
        out = self.one(T % 1 + " box authpriv.info sshd[5]: Accepted publickey for root from 198.51.100.13 port 1 ssh2: ED25519 %s\n" % FP
                       + T % 2 + " box authpriv.notice su: + /dev/pts/0 bob:root\n"
                       + T % 3 + " box authpriv.info login[6]: root login on 'tty1'\n"
                       + T % 4 + " box authpriv.info doas: carol ran command sh as root from /home/carol\n", name="messages")
        text = "\n".join(out)
        self.assertEqual(len(out), 4, out)
        for part in ("198.51.100.13", "account bob", "console tty1", "carol (doas)"):
            self.assertIn(part, text)

    def test_alpine_root_password_in_log_watch(self):
        self.log(T % 1 + " box authpriv.info sshd[5]: Accepted password for root from 198.51.100.14 port 1 ssh2\n", name="messages")
        self.assertIn("root signed in over SSH with a password", "".join(self.sh("check_host_logs")))

    def test_pkexec_doas_run0_and_su_without_name(self):
        out = self.one(T % 1 + " box pkexec[4]: bob: Executing command [USER=root] [TTY=/dev/pts/0] [CWD=/home/bob] [COMMAND=/usr/bin/bash]\n"
                       + T % 1 + " box pkexec[4]: pam_unix(polkit-1:session): session opened for user root(uid=0) by bob(uid=1000)\n"
                       + T % 2 + " box doas: pam_unix(doas:session): session opened for user root(uid=0) by carol(uid=1001)\n"
                       + T % 3 + " box run0[8]: pam_unix(systemd-run0:session): session opened for user root(uid=0) by dave(uid=1002)\n"
                       + T % 4 + " box su[2]: pam_unix(su:session): session opened for user root(uid=0) by (uid=1003)\n")
        text = "\n".join(out)
        self.assertEqual(len(out), 4, out)   # pkexec's two lines are one way in
        for part in ("bob (pkexec)", "carol (doas)", "dave (run0)", "account uid 1003"):
            self.assertIn(part, text)

    def test_root_itself_and_cron_are_quiet(self):
        self.assertEqual(self.one(T % 1 + " box CRON[9]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)\n"
                                  + T % 1 + " box su[3]: pam_unix(su:session): session opened for user root(uid=0) by bob(uid=0)\n"
                                  + T % 1 + " box su[3]: (to root) root on none\n"), [])

    def test_empty_password_ssh(self):
        out = self.one(T % 1 + " box sshd[1]: Accepted none for root from 198.51.100.15 port 1 ssh2\n")
        self.assertEqual(len(out), 1, out)
        self.assertIn("NEW-ROOT-SIGNIN", out[0])

    def test_forged_lines_do_not_bury_a_real_sign_in(self):
        forged = "".join("%s box su[2]: (to root) a%04d on pts/1\n" % (T % (i % 60), i) for i in range(500))
        self.log(forged + key(59, "198.51.100.20"))
        self.assertIn("198.51.100.20", "\n".join(self.check()))   # newest first
        self.log(key(1, "198.51.100.21") + forged.replace(" a", " b"))
        out = self.check()
        self.assertIn("491 more new ways in as root", out[-1])   # written after it: counted, listed in the file
        with open(self.t + "/d/signin-more.txt") as f:
            self.assertIn("198.51.100.21", f.read())

    def test_control_characters_stay_out_of_state(self):
        self.one(T % 1 + " box sshd[1]: Accepted publickey for root from 198.51.100.23 port 1 ssh2: ED25519\x1b[31m %s\n" % FP)
        with open(self.t + "/d/signin-seen.txt", "rb") as f:
            self.assertNotIn(b"\x1b", f.read())

    def test_gap_does_not_count_repeats_again(self):
        self.one(key(1, "198.51.100.27"))
        os.rename(self.root + "/var/log/auth.log", self.t + "/aside")
        self.log("x\n", name="syslog")
        self.check()
        os.rename(self.t + "/aside", self.root + "/var/log/auth.log")
        self.check()
        with open(self.t + "/d/signin-day.txt") as f:
            self.assertEqual(f.read().strip(), "")


@unittest.skipIf(os.name == "nt", "needs a POSIX shell")
class UrgentRootPassword(unittest.TestCase):
    setUp = test_urgentmatch.Urgent.setUp
    send = test_urgentmatch.Urgent.send

    def test_root_password_sign_in_is_urgent_every_time(self):
        line = "LOG-WATCH: Log: other | Log: root signed in over SSH with a password from 198.51.100.7 at Dec 26 10:00:00\n"
        self.assertIn("SENT", self.send(line))
        self.assertIn("SENT", self.send(line.replace("10:00:00", "11:00:00")))   # no cooldown
        self.assertEqual(self.send("LOG-WATCH: Log: new account created: Log: root signed in over SSH\n"), "")


if __name__ == "__main__":
    unittest.main()
