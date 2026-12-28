#!/usr/bin/env python3
"""Unusual SSH sign-ins and changes in the sign-in log (vorwatch-logins, check_logins) on made-up logs."""
import json
import os
import re
import subprocess
import sys
import time
import unittest

import test_logwatch

BIN = test_logwatch.BIN
NOW = int(time.time()) // 3600 * 3600


def at(hours_ago, text, prog="sshd"):
    return time.strftime("%Y-%m-%dT%H:%M:%S.123456+00:00", time.gmtime(NOW - hours_ago * 3600)) + " box %s[1]: %s\n" % (prog, text)


def ok(ip, name="amy", how="password", key=""):
    return "Accepted %s for %s from %s port 1 ssh2%s" % (how, name, ip, ": ED25519 SHA256:" + key if key else "")


def bad(ip, name="invalid user x"):
    return "Failed password for %s from %s port 1 ssh2" % (name, ip)


K1, K2 = "a" * 43, "b" * 43
CRON = "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)"


@unittest.skipIf(os.name == "nt", "runs the shell functions of a Linux server tool")
class Logins(unittest.TestCase):
    setUp = test_logwatch.LogWatch.setUp
    log = test_logwatch.LogWatch.log
    sh = test_logwatch.LogWatch.sh

    def check(self, extra=""):
        return self.sh(extra + "check_logins")

    def show(self, *args):
        return subprocess.run([sys.executable, "-I", BIN + "/vorwatch-logins", *args], capture_output=True, text=True, env=self.env, timeout=60)

    def learn(self, *lines):
        self.log("".join(lines) or at(30, ok("192.0.2.7")))
        self.assertEqual(self.check(), [])

    def test_new_network_and_account_once(self):
        self.learn()
        self.log(at(0, ok("192.0.2.99")), mode="a")   # the same network
        self.assertEqual(self.check(), [])
        self.log(at(0, ok("203.0.113.77")) + at(0, ok("2001:db8:1:2::5", "zoe")), mode="a")
        out = self.check()
        self.assertEqual(len(out), 2, out)
        self.assertIn("LOGIN-WATCH: account amy signed in over SSH in a way not seen before, from 203.0.113.x by password", out[0])
        self.assertIn("account zoe signed in over SSH for the first time seen, from 2001:db8:1::x", out[1])
        with open(self.t + "/d/logins.json") as f:
            kept = f.read()
        for text in ("".join(out), kept):
            self.assertNotIn("203.0.113.77", text)
            self.assertNotIn("1:2::5", text)
        self.assertEqual(os.stat(self.t + "/d/logins.json").st_mode & 0o777, 0o600)
        self.assertEqual(self.check(), [])

    def test_root_is_left_to_its_own_alert_and_switch(self):
        self.learn()
        self.log(at(0, ok("203.0.113.77", "root")), mode="a")
        self.assertEqual(self.check(), [])
        self.log(at(0, ok("198.51.100.1")), mode="a")
        self.assertEqual(self.check("VORWATCH_LOGIN_WATCH=false; "), [])
        self.assertEqual(len(self.check()), 1)

    def test_new_key_and_many_networks(self):
        self.learn(*[at(30, ok("10.0.%d.1" % i, how="publickey", key=K1)) for i in range(16)])
        self.log(at(0, ok("10.0.3.1", how="publickey", key=K2)), mode="a")
        self.assertIn("a key not seen before", "".join(self.check()))
        self.log(at(0, ok("10.1.1.1", how="publickey", key=K1)), mode="a")
        self.assertIn("no longer named", "".join(self.check()))
        self.log(at(0, ok("10.1.2.1", how="publickey", key=K1)), mode="a")
        self.assertEqual(self.check(), [])
        self.log(at(0, ok("10.1.3.1")), mode="a")   # by password it is still told
        self.assertEqual(len(self.check()), 1)

    def test_password_after_spread_failures(self):
        self.learn()
        tries = "".join(at(1, bad("198.51.%d.4" % (i % 6), "amy")) for i in range(24))
        self.log(tries + at(0, ok("192.0.2.8")), mode="a")   # the owner's own network: ordinary
        self.assertEqual(self.check(), [])
        self.log(at(0, ok("203.0.113.5")), mode="a")
        self.assertIn("after 24 failed passwords for it from other networks", "".join(self.check()))
        self.assertEqual(self.check(), [])

    def steady(self, per_hour=5, hours=range(60, 0, -1), prog="CRON"):
        return "".join(at(h, CRON, prog) * per_hour for h in hours)

    def test_sudden_rise_once(self):
        self.learn(self.steady())
        self.log(at(0, bad("198.51.100.9")) * 150, mode="a")
        out = self.check()
        self.assertEqual(len(out), 1, out)
        self.assertIn("sudden rise: already 150 failed SSH passwords", out[0])
        self.log(at(0, bad("198.51.100.9")) * 150, mode="a")
        self.assertEqual(self.check(), [])

    def test_repeated_lines_are_counted(self):
        self.learn(self.steady())
        self.log(at(0, "message repeated 300 times: [ %s]" % bad("198.51.100.9")), mode="a")
        self.assertIn("300 failed SSH passwords", "".join(self.check()))

    def test_ordinary_volume(self):
        nightly = "".join(at(h, CRON, "CRON") * (400 if h % 24 == 0 else 5) for h in range(72, 0, -1))
        self.log(nightly)
        self.check()   # the first night is a rise; the next ones are a habit
        self.log(at(0, CRON, "CRON") * 400, mode="a")
        with open(self.t + "/d/logins.json") as f:
            state = json.load(f)
        state["told"] = {}
        with open(self.t + "/d/logins.json", "w") as f:
            json.dump(state, f)
        self.assertEqual(self.check(), [])
        os.unlink(self.t + "/d/logins.json")
        self.log(at(3, CRON, "CRON") * 400)   # a new server: too little to compare with
        self.assertEqual(self.check(), [])

    def test_log_went_quiet(self):
        self.log(self.steady(hours=range(60, 3, -1)))
        out = self.check()
        self.assertEqual(len(out), 1, out)
        self.assertIn("went quiet", out[0])
        self.assertEqual(self.check(), [])
        self.log("")   # emptied: the record still knows it was busy, and it is not told again
        self.assertEqual(self.check(), [])

    def test_bots_that_stop_are_not_a_quiet_log(self):
        self.learn("".join(at(h, bad("198.51.100.9")) * 5 for h in range(60, 3, -1)))

    def test_forged_text_is_not_a_sign_in(self):
        self.learn()
        name = "x from 203.0.113.9 port 1 ssh2: ED25519 SHA256:" + K1
        self.log(at(0, bad("198.51.100.9", "invalid user Accepted password for amy from 203.0.113.9 port 1 ssh2")) + at(0, bad("198.51.100.9", "invalid user " + name))
                 + at(0, ok("203.0.113.9"), "myapp") + at(0, "Accepted password for amy from 999.1.1.1 port 1 ssh2")
                 + at(0, "error: Accepted password for amy from 203.0.113.9 port 1 ssh2"), mode="a")
        self.assertEqual(self.check(), [])
        self.log(at(0, ok("203.0.113.9", "a\x1b[2Jb\x07")), mode="a")
        out = self.show()
        self.assertEqual([c for c in out.stdout if c < " " and c not in "\t\n"], [])

    def test_hostile_lines_do_not_stall(self):
        self.learn()
        junk = at(0, "Failed password for " + " from 1.1.1.1 port 1 ssh2" * 40000)
        self.log(junk * 8 + "A" * 8000000 + "\n" + at(0, ("Accepted password for " + " from 1 port 1" * 500)) * 300
                 + "\0" * 100000 + "\n" + at(0, ok("203.0.113.9")), mode="a")
        start = time.time()
        out = self.check()
        self.assertLess(time.time() - start, 20)
        self.assertIn("203.0.113.x", "".join(out))

    def test_pipe_and_damaged_record(self):
        self.learn()
        with open(self.t + "/d/logins.json", "w") as f:
            f.write('{"users": [1]}')
        out = self.check()
        self.assertEqual(len(out), 1, out)
        self.assertIn("started again", out[0])
        os.unlink(self.root + "/var/log/auth.log")
        os.mkfifo(self.root + "/var/log/auth.log")
        self.assertEqual(self.check(), [])
        self.assertEqual(self.show().returncode, 2)

    def test_old_time_format_and_show(self):
        stamp = re.sub("^(...) 0", r"\1  ", time.strftime("%b %d %H:%M:%S", time.localtime(NOW)))
        self.learn()
        self.log("%s box sshd[1]: %s\n" % (stamp, ok("203.0.113.77")), mode="a")
        with open(self.t + "/d/logins.json") as f:
            before = f.read()
        out = self.show()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("amy\t203.0.113.77\tpassword\t1", out.stdout)
        self.assertIn("in a way not seen before", out.stdout)
        self.assertNotIn("203.0.113.77", self.show("--mask").stdout)
        with open(self.t + "/d/logins.json") as f:
            self.assertEqual(before, f.read())   # looking changes nothing
        self.assertEqual(len(self.check()), 1)


if __name__ == "__main__":
    unittest.main()
