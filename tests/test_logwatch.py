#!/usr/bin/env python3
"""Log alerts end to end (check_host_logs, the known-bad SSH check, vorwatch-rules) on a made-up root folder."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
ROOT_PW = "%s box sshd[1]: Accepted password for root from 198.51.100.7 port 1 ssh2\n"


@unittest.skipIf(os.name == "nt", "runs the shell functions of a Linux server tool")
class LogWatch(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="vwlog-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.root = self.t + "/root"
        os.makedirs(self.root + "/var/log")
        os.makedirs(self.t + "/d")
        self.env = dict(os.environ, HOME=self.t, VORWATCH_DIR=self.t + "/d", VORWATCH_CONFIG=self.t + "/none",
                        VORWATCH_SYS_ROOT=self.root, VORWATCH_RULES=self.t + "/none", PYTHONDONTWRITEBYTECODE="1")

    def log(self, text, name="auth.log", mode="w"):
        with open(self.root + "/var/log/" + name, mode) as f:
            f.write(text)

    def sh(self, script):
        load = 'set -u; eval "$(sed \'/^case "${1:-help}" in$/,$d\' "$0")"; set +u; '
        stubs = 'alert() { echo "ALERT: $*"; }; sudo() { [ "$1" = -n ] && shift; "$@"; }\n'
        r = subprocess.run(["bash", "-c", load + stubs + script, BIN + "/vorwatch"], capture_output=True, text=True,
                           env=self.env, timeout=120)
        return [l for l in r.stdout.splitlines() if l.startswith("ALERT")]

    def test_second_root_sign_in_alerts_again(self):
        self.log(ROOT_PW % "Dec 26 10:00:00")
        self.assertIn("root signed in", "".join(self.sh("check_host_logs")))
        self.assertEqual(self.sh("check_host_logs"), [])
        self.log(ROOT_PW % "Dec 27 08:00:00", mode="a")
        out = self.sh("check_host_logs")
        self.assertEqual(len(out), 1, out)
        self.assertIn("at Dec 27 08:00:00", out[0])
        self.assertNotIn("Dec 26", out[0])   # the alert names only the new sign-in

    def test_rotation_just_after_a_sign_in(self):
        self.log("")
        self.assertEqual(self.sh("check_host_logs"), [])   # an empty log is quiet, not unreadable
        self.log(ROOT_PW % "Dec 26 10:00:00", mode="a")
        os.rename(self.root + "/var/log/auth.log", self.root + "/var/log/auth.log.1")
        self.log("")
        self.assertIn("root signed in", "".join(self.sh("check_host_logs")))

    def test_no_log_is_said_once_and_keeps_state(self):
        self.log(ROOT_PW % "Dec 26 10:00:00")
        self.assertEqual(len(self.sh("check_host_logs")), 1)
        os.rename(self.root + "/var/log/auth.log", self.t + "/aside")
        out = self.sh("check_host_logs")
        self.assertIn("no sign-in log could be read", "".join(out))
        self.assertEqual(self.sh("check_host_logs"), [])
        os.rename(self.t + "/aside", self.root + "/var/log/auth.log")
        self.assertEqual(self.sh("check_host_logs"), [])   # the same sign-in is not reported twice

    def test_known_bad_ssh(self):
        stub = ('journalctl() { case " $* " in *" -u sshd "*) printf "%s\\n" '
                '"x sshd[1]: Failed password for invalid user from 192.0.2.1 port 1 ssh2 from 2001:db8::66 port 2 ssh2" '
                '"x sshd[1]: Failed password for bob from 192.0.2.66 port 2 ssh2";; esac; }\n'
                'ip_in_blocklist() { case "$1" in 192.0.2.66|2001:db8::66) return 0;; esac; return 1; }\n'
                'ip_in_trusted() { return 1; }\n')
        out = self.sh(stub + "check_recent_auth_against_blocklist; check_recent_auth_against_blocklist")
        self.assertEqual(len(out), 2, out)   # RHEL's unit name, IPv6, once per day
        self.assertTrue(any("2001:db8::66" in o for o in out))

    def test_rules_read_the_text_log_without_a_journal(self):
        self.log("".join("Dec 26 10:00:%02d box sshd[1]: Failed password for bob from 203.0.113.50 port 1 ssh2\n" % i
                         for i in range(10)), name="secure")
        path = self.t + "/bin"
        os.makedirs(path)
        for tool in ("bash", "awk", "sed", "tail", "grep", "cat", "sort", "head", "tr", "printf"):
            found = shutil.which(tool)
            if found:
                os.symlink(found, os.path.join(path, tool))
        env = dict(self.env, PATH=path)   # no journalctl
        r = subprocess.run([path + "/bash", BIN + "/vorwatch-rules"], capture_output=True, text=True, env=env, timeout=120)
        self.assertIn("ssh-password-guessing\tT1110\t203.0.113.50", r.stdout, r.stderr)


if __name__ == "__main__":
    unittest.main()
