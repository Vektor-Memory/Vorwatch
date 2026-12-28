#!/usr/bin/env python3
"""Account and SSH key audit (vorwatch-iam) on made-up servers: planted problems and their safe twins."""
import base64
import importlib.machinery
import importlib.util
import os
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
_l = importlib.machinery.SourceFileLoader("iam", os.path.join(BIN, "vorwatch-iam"))
iam = importlib.util.module_from_spec(importlib.util.spec_from_loader("iam", _l))
_l.exec_module(iam)
DAY = 86400
PASSWD = "root:x:0:0::/root:/bin/bash\namy:x:1000:1000::/home/amy:/bin/bash\n"
SHADOW = "root:!:1::\namy:$6$fakehash:1::\n"


def key(kind="ssh-ed25519", seed=b"a", name=" amy@laptop"):
    return "%s %s%s\n" % (kind, base64.b64encode(struct.pack(">I", len(kind)) + kind.encode() + seed * 40).decode(), name)


@unittest.skipIf(os.name == "nt", "checks a Linux server's files")
class Accounts(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = os.path.realpath(tmp.name)
        self.put("etc/passwd", PASSWD)
        self.put("etc/shadow", SHADOW)

    def put(self, path, data):
        full = os.path.join(self.root, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())
        return full

    def run_iam(self):
        r = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-iam")], capture_output=True, text=True, timeout=60,
                           env=dict(os.environ, VORWATCH_SYS_ROOT=self.root))
        self.assertTrue(r.stdout.startswith("OK"), r.stdout + r.stderr)
        self.assertNotIn("crashed", r.stdout)
        self.assertNotIn("fakehash", r.stdout)
        return r.stdout

    def lastlog(self, times):
        size = 296 if iam.WIDE else 292
        data = bytearray(size * (max(times) + 1))
        for uid, t in times.items():
            struct.pack_into("=q" if iam.WIDE else "=i", data, uid * size, int(t))
        self.put("var/log/lastlog", bytes(data))

    def test_unused_account(self):
        now = time.time()
        self.lastlog({0: now, 1000: now - 200 * DAY})
        self.assertIn("LOW\t%s/etc/passwd\taccount amy has not signed in for more than 90 days" % self.root, self.run_iam())
        self.put("etc/group", "sudo:x:27:amy\n")
        self.assertIn("MEDIUM\t%s/etc/passwd\taccount amy has not signed in" % self.root, self.run_iam())
        # a key used without a terminal is only in the sign-in log
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(now - DAY))
        self.put("var/log/auth.log", stamp + " h sshd[1]: Accepted publickey for amy from 192.0.2.1 port 1 ssh2: ED25519 SHA256:abcdefghijklmnopqrstuv\n")
        self.assertNotIn("has not signed in", self.run_iam())

    def test_unused_account_twins(self):
        now = time.time()
        self.assertIn("unused accounts were not judged", self.run_iam())   # no record at all is not "never"
        self.lastlog({0: now, 1000: now - DAY})
        self.assertNotIn("signed in", self.run_iam())
        self.lastlog({0: now, 1000: 0})
        self.assertIn("amy can sign in, but no sign-in is recorded", self.run_iam())
        self.put("etc/shadow", "root:!:1::\namy:$6$fakehash:%d::\n" % (now / DAY - 3))   # made three days ago
        self.assertNotIn("no sign-in is recorded", self.run_iam())
        self.put("etc/shadow", "root:!:1::\namy:!:1::\n")   # locked, and no key: not an open door
        self.assertNotIn("no sign-in is recorded", self.run_iam())

    def test_lastlog2_and_wtmp(self):
        now = int(time.time())
        db = os.path.join(self.root, "var/lib/lastlog/lastlog2.db")
        os.makedirs(os.path.dirname(db))
        c = sqlite3.connect(db)
        c.execute("CREATE TABLE Lastlog2 (Name TEXT PRIMARY KEY, Time INTEGER, TTY TEXT, RemoteHost TEXT, Service TEXT)")
        c.execute("INSERT INTO Lastlog2 VALUES ('amy', ?, '', '', '')", (now - 300 * DAY,))
        c.commit()
        c.close()
        with open(db, "rb") as f:
            before = f.read()
        self.assertIn("amy has not signed in", self.run_iam())
        with open(db, "rb") as f:
            self.assertEqual(before, f.read())
        self.assertEqual(os.listdir(os.path.dirname(db)), ["lastlog2.db"])
        size, at = (400, 344) if iam.WIDE else (384, 340)
        rec = bytearray(size)
        struct.pack_into("=h", rec, 0, 7)
        rec[44:47] = b"amy"
        struct.pack_into("=q" if iam.WIDE else "=i", rec, at, now - DAY)
        self.put("var/log/wtmp", bytes(rec) + b"cut")
        self.assertNotIn("amy has not signed in", self.run_iam())
        self.put("var/lib/lastlog/lastlog2.db", b"not a database" * 100)
        self.assertIn("lastlog2) could not be read", self.run_iam())

    def test_password_missing_in_passwd_itself(self):
        self.put("etc/passwd", PASSWD + "eve::1001:1001::/home/eve:/bin/sh\nnob::1002:1002::/:/usr/sbin/nologin\n")
        out = self.run_iam()
        self.assertIn("account eve has an empty password", out)
        self.assertNotIn("nob has an empty", out)
        self.assertNotIn("amy has an empty", out)

    def test_keys_without_account_or_name(self):
        self.put("home/amy/.ssh/authorized_keys", key())
        self.put("home/gone/.ssh/authorized_keys", key(seed=b"b"))
        out = self.run_iam()
        self.assertEqual(out.count("authorised keys without an account"), 1, out)
        self.assertIn("/home/gone/.ssh/authorized_keys\tauthorised keys without", out)
        self.assertNotIn("carry no name", out)
        self.put("home/amy/.ssh/authorized_keys", key() + key(seed=b"c", name=""))
        self.assertIn("1 of 2 authorised keys of amy carry no name", self.run_iam())
        self.put("etc/nsswitch.conf", "passwd: files sss\n")   # accounts from a directory are not in passwd
        self.assertNotIn("without an account:", self.run_iam())

    def test_keys_where_the_server_looks(self):
        self.put("etc/ssh/sshd_config", "Include sshd_config.d/*.conf\n")
        self.put("etc/ssh/sshd_config.d/k.conf", "AuthorizedKeysFile /etc/ssh/keys/%u.pub\n")
        self.put("etc/ssh/keys/amy.pub", key("ssh-dss"))
        self.put("etc/ssh/keys/old.pub", key(seed=b"d"))
        self.put("etc/ssh/keys/README", key(seed=b"e"))
        out = self.run_iam()
        self.assertIn("keys/amy.pub\taccount amy accepts a weak key (ssh-dss", out)
        self.assertIn("keys/old.pub\tauthorised keys without an account", out)
        self.assertNotIn("README", out)

    def test_owner_of_the_file(self):
        class Fake:
            sys_root = ""
        self.assertTrue(iam.wrong_owner(Fake, 1001, 1000))
        self.assertFalse(iam.wrong_owner(Fake, 1000, 1000))
        self.assertFalse(iam.wrong_owner(Fake, 0, 1000))
        path = self.put("home/amy/.ssh/authorized_keys", key())
        self.assertNotIn("belong to another account", self.run_iam())
        if os.geteuid() == 0:
            os.chown(path, 1001, 1001)
            self.assertIn("keys of amy belong to another account (uid 1001)", self.run_iam())

    def second(self, conf, pam=""):
        self.put("etc/ssh/sshd_config", conf)
        self.put("etc/pam.d/sshd", pam)
        return [l.split("\t")[2] + " " + l.split("\t")[4] for l in self.run_iam().splitlines() if "second step (MFA)" in l]

    def test_second_step(self):
        otp = "auth required pam_google_authenticator.so\n@include common-auth\n"
        both = "UsePAM yes\nAuthenticationMethods publickey,keyboard-interactive\n"
        self.assertIn("MEDIUM SSH lets people in with a password alone", self.second("UsePAM yes\n")[0])
        self.assertIn("LOW SSH lets people in with a key alone", self.second("PasswordAuthentication no\nKbdInteractiveAuthentication no\n")[0])
        self.assertEqual(self.second(both), [])
        self.assertEqual(self.second("AuthenticationMethods publickey,password\n"), [])
        self.assertIn("password alone", self.second("UsePAM yes\nAuthenticationMethods publickey,password keyboard-interactive\n")[0])
        self.assertIn("password alone", self.second("AuthenticationMethods password,password\n")[0])
        self.assertEqual(self.second("UsePAM yes\nPubkeyAuthentication no\n", otp), [])
        self.assertIn("lets accounts without one through", self.second("UsePAM yes\n", otp.replace(".so", ".so nullok"))[0])
        self.assertIn("password alone", self.second("UsePAM yes\n", "# " + otp)[0])
        out = self.second(both + "Match User amy\n  AuthenticationMethods any\n")
        self.assertEqual(len(out), 1, out)
        self.assertIn("(for User amy)", out[0])

    def test_second_step_twins(self):
        self.put("etc/shadow", "root:!:1::\namy:!:1::\n")   # nobody has a password, so none can be stolen
        self.assertIn("key alone", self.second("UsePAM yes\n")[0])
        self.put("home/amy/.ssh/authorized_keys", key("sk-ssh-ed25519@openssh.com"))
        self.assertEqual(self.second("UsePAM yes\n"), [])
        os.unlink(self.root + "/etc/ssh/sshd_config")
        self.assertIn("a second step at sign-in was not judged", self.run_iam())

    def test_include_loop_ends(self):
        self.assertLess(len(self.second("Include /etc/ssh/sshd_config\nInclude /etc/ssh/sshd_config\n")), 2)
        self.assertIn("too many files", self.run_iam())


if __name__ == "__main__":
    unittest.main()
