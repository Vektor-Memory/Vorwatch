#!/usr/bin/env python3
"""Sign-in alerts and file watch: no missed, doubled or flooding alerts. Made-up log lines and files only."""
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from importlib.machinery import SourceFileLoader

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True
H = SourceFileLoader("ha9", os.path.join(ROOT, "bin", "vorwatch-hostaudit")).load_module()
V = open(os.path.join(ROOT, "bin", "vorwatch"), encoding="utf-8").read()
BASH = shutil.which("bash")


def L(msg, t="Dec 26 10:00:00", prog="sshd[1]"):
    return "%s h %s: %s\n" % (t, prog, msg)


def ROOTPW(ip, t="Dec 26 10:00:00"):
    return L("Accepted password for root from %s port 5 ssh2" % ip, t)


def put(path, text):
    with open(path, "w") as f:
        f.write(text)


def func(name):
    return re.search(r"^%s\(\) \{.*?^\}\n" % re.escape(name), V, re.M | re.S).group(0)


@unittest.skipIf(os.name == "nt" or not BASH, "needs a POSIX shell")
class T(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        os.makedirs(self.d + "/root/var/log")
        os.makedirs(self.d + "/data")

    def log(self, text, name="auth.log"):
        with open(self.d + "/root/var/log/" + name, "w", newline="") as f:
            f.write(text)

    def found(self):
        return H.logs(self.d + "/root")

    # ---- the helper
    def test_same_address_later_is_new(self):
        self.log(ROOTPW("198.51.100.7") + ROOTPW("198.51.100.7", "Dec 27 08:00:00"))
        self.assertEqual(sum("root signed in" in f for f in self.found()), 2)

    def test_forged_sign_ins_cannot_push_root_out(self):
        text = ""
        for n in range(1, 61):
            ip = "2001:db8::%x" % n
            text += L("Failed password for bob from %s port 1 ssh2" % ip) * 5 + L("Accepted password for bob from %s port 1 ssh2" % ip)
        self.log(text + ROOTPW("203.0.113.200"))
        out = self.found()
        self.assertIn("root signed in", out[0])

    def test_brute_force_cannot_push_account_changes_out(self):
        text = "".join(L("Failed password for bob from 2001:db8::%x port 1 ssh2" % n) * 20 for n in range(1, 60))
        self.log(text + L("add 'eve' to group 'sudo'", prog="usermod[9]") + L("new user: name=eve, UID=1001", prog="useradd[9]"))
        out = " | ".join(self.found())
        self.assertIn("administrator group: eve", out)
        self.assertIn("new account created: eve", out)

    def test_no_readable_log_is_not_nothing_found(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = H.main(["logs", "--root", self.d + "/root"])
        self.assertEqual(rc, 3)
        self.log("")
        with redirect_stdout(buf):
            rc = H.main(["logs", "--root", self.d + "/root"])
        self.assertEqual(rc, 0)

    # ---- check_host_logs
    def host_logs(self, helper_out, rc=0, allow="", runs=1):
        if allow:
            with open(self.d + "/data/allow.txt", "w") as f:
                f.write(allow)
        script = ('DIR="%s"; DATE=now; LOG="$DIR/alerts.log"; RUN_ALERTS=""; STATE_WRITE_FAILED=""; ACCT_GROUP=""; ATTACK_TAGS=false\n'
                  '_hostaudit() { cat "$DIR/helper.txt"; return %d; }\n' % (self.d + "/data", rc)
                  + "".join(func(f) for f in ("_save_state", "_text_hits", "_allowed", "_account_alert", "_short_addresses", "alert", "check_host_logs"))
                  + 'for i in $(seq %d); do check_host_logs; done; printf "%%s" "$RUN_ALERTS"' % runs)
        with open(self.d + "/data/helper.txt", "w") as f:
            f.write(helper_out)
        return [l for l in subprocess.run([BASH, "-c", script], capture_output=True, text=True, timeout=60).stdout.splitlines() if l]

    def test_failed_read_keeps_what_was_reported(self):
        one = "Log: root signed in over SSH with a password from 198.51.100.7 (log time Dec 26 10:00:00)\n"
        self.assertEqual(len(self.host_logs(one)), 1)
        out = self.host_logs("", rc=3, runs=2)
        self.assertEqual(len(out), 1)                      # said once, after two checks
        self.assertIn("could be read", out[0])
        self.assertEqual(self.host_logs(one), [])          # readable again: no repeat

    def test_allow_entry_hides_only_its_own_finding(self):
        out = self.host_logs("Log: root signed in over SSH with a password from 198.51.100.7 (log time Dec 26 10:00:00)\n"
                             "Log: program killed for lack of memory: node\n",
                             allow="2099-12-31 Log: program killed for lack of memory: node\n")
        self.assertEqual(len(out), 1)
        self.assertIn("root signed in", out[0])
        self.assertNotIn("lack of memory", out[0])

    def test_state_without_log_time_is_not_reported_again(self):
        with open(self.d + "/data/once-hostlogs.txt", "w") as f:
            f.write("Log: root signed in over SSH with a password from 198.51.100.7\n")
        self.assertEqual(self.host_logs("Log: root signed in over SSH with a password from 198.51.100.7 (log time Dec 26 10:00:00)\n"), [])

    # ---- urgent email
    def test_failed_urgent_email_is_retried_without_raising_everything_again(self):
        data = self.d + "/data"
        put(data + "/once-ports.txt", "0.0.0.0:4444\n")
        script = ('DIR="%s"; DATE=now; LOG="$DIR/alerts.log"; EMAIL_TO=x; EMAIL_URGENT_STATE="$DIR/u"; EMAIL_URGENT_COOLDOWN_HOURS=4\n'
                  'STATE_WRITE_FAILED=""\n'
                  'send_email() { printf "%%s\\n" "$2" >> "$DIR/sent.txt"; return "$RC"; }\n' % data
                  + func("_save_state") + func("_text_hits") + func("check_urgent_and_notify")
                  + 'RC=2; RUN_ALERTS="Critical file hash changed since baseline: /etc/ssh/sshd_config"; check_urgent_and_notify\n'
                  + 'RC=0; RUN_ALERTS=""; check_urgent_and_notify\n')
        subprocess.run([BASH, "-c", script], capture_output=True, text=True, timeout=60)
        self.assertTrue(os.path.exists(data + "/once-ports.txt"))
        with open(data + "/sent.txt") as f:
            sent = f.read()
        self.assertEqual(sent.count("sshd_config"), 2)       # failed once, then sent with the next check
        self.assertFalse(os.path.exists(data + "/urgent-pending.txt"))

    def test_baseline_keeps_reported_sign_ins(self):
        body = func("cmd_baseline")
        self.assertNotRegex(body, r'rm -f "\$DIR"/once-\*\.txt')
        self.assertIn("once-hostlogs.txt", body)

    # ---- file watch: thousands of changes at once
    def test_many_changes_summarised_once(self):
        os.makedirs(self.d + "/root/etc/junk")
        put(self.d + "/root/etc/base", "x")
        script = ('set -uo pipefail\n'
                  'for f in _save_state _drop_own _fim_hold_back _fim_list _fim_held_first _fim_ages check_file_tree; do eval "$(sed -n "/^$f() {/,/^}/p" "$1")"; done\n'
                  'eval "$(grep -m1 "^_FIM_PATH=" "$1")"\n'
                  'alert() { echo "$1"; }; sudo() { shift; "$@"; }\n'
                  'STATE_WRITE_FAILED=""; INSTALL_MANIFEST=/nonexistent; FIM_CHECKS=true; FIM_SKIP="^$"; DIR="$2"; SYS_ROOT="$3"; VORWATCH_FIM_DIRS=/etc\n'
                  'check_file_tree\n')
        run = lambda: subprocess.run([BASH, "-c", script, "t", os.path.join(ROOT, "bin", "vorwatch"), self.d + "/data", self.d + "/root"],
                                     capture_output=True, text=True, timeout=300).stdout.splitlines()
        self.assertEqual(run(), [])
        for i in range(600):
            put(self.d + "/root/etc/junk/f%04d" % i, "x")
        os.makedirs(self.d + "/root/etc/profile.d")
        put(self.d + "/root/etc/profile.d/zz.sh", "x")
        first = run()
        self.assertEqual(len(first), 51, first[-1:])
        self.assertIn("/etc/profile.d (1)", first[-1])        # a lone file stands out in the summary
        self.assertEqual(run(), [])                            # not listed again, 50 a check, for hours


if __name__ == "__main__":
    unittest.main()
