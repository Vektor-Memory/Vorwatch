#!/usr/bin/env python3
"""vorwatch-hostaudit on a made-up root folder; the real system is never read."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-hostaudit")
loader = importlib.machinery.SourceFileLoader("hostaudit", TOOL)
h = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(h)

S = "Dec 26 10:00:00 box "


class Fake(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name

    def put(self, path, text):
        full = os.path.join(self.root, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", newline="\n") as f:
            f.write(text)

    def test_who_from_audit(self):
        self.put("etc/passwd", "alice:x:1000:1000::/home/alice:/bin/sh\n")
        self.put("etc/crontab", "x\n")
        self.put("var/log/audit/audit.log",
                 'type=SYSCALL msg=audit(1700000000.1:7): success=yes auid=1000 uid=0 exe="/usr/bin/vim"\n'
                 'type=PATH msg=audit(1700000000.1:7): item=0 name="/etc/crontab"\n'
                 'type=SYSCALL msg=audit(1700000100.1:8): success=no auid=0 exe="/usr/bin/tee"\n'
                 'type=PATH msg=audit(1700000100.1:8): item=0 name="/etc/crontab"\n')
        out = list(h.who(self.root, ["/etc/crontab", "/etc/gone"]))
        self.assertIn("login alice (uid 1000), ran /usr/bin/vim", out[0])
        self.assertNotIn("tee", out[0])
        self.assertIn("file is gone", out[1])
        self.assertIn("not recorded", out[1])

    def test_log_rules(self):
        fail = S + "sshd[1]: Failed password for invalid user x from 9.9.9.9 port 1 ssh2 from 203.0.113.5 port 22 ssh2\n"
        self.put("var/log/auth.log", fail * 20 +
                 S + "sshd[1]: Accepted password for root from 203.0.113.5 port 22 ssh2\n" +
                 S + "useradd[2]: new user: name=eve, UID=1001, GID=1001\n" +
                 S + "usermod[3]: add 'eve' to group 'sudo'\n" +
                 S + "sudo:   bob : user NOT in sudoers ; TTY=pts/0 ;\n" +
                 S + "app[4]: new user: name=quiet, sshd: Failed password\n")
        out = "\n".join(h.logs(self.root))
        for want in ("failed SSH passwords from 203.0.113.5", "with a password from 203.0.113.5",
                     "after repeated failures", "created: eve", "administrator group: eve", "rights: bob"):
            self.assertIn(want, out)
        self.assertNotIn("9.9.9.9", out)
        self.assertNotIn("quiet", out)

    def test_quiet_log(self):
        self.put("var/log/auth.log", S + "sshd[1]: Accepted publickey for bob from 10.0.0.2 port 5 ssh2: RSA x\n" +
                 (S + "sshd[1]: Failed password for bob from 10.0.0.3 port 5 ssh2\n") * 4)
        self.assertEqual(h.logs(self.root), [])

    def test_harden(self):
        self.put("proc/sys/kernel/kptr_restrict", "0\n")
        self.put("proc/sys/fs/protected_fifos", "1\n")
        self.put("etc/sudoers.d/a", "deploy ALL=(ALL) NOPASSWD: ALL\n# x ALL=(ALL) NOPASSWD: ALL\n"
                                    "ci ALL=(root) NOPASSWD: /usr/bin/systemctl\n")
        self.put("etc/group", "x\n")
        real = os.stat

        def fake(path, *a, **k):
            st = real(path, *a, **k)
            bits = 0o100666 if str(path).replace(os.sep, "/").endswith("etc/group") else 0o100600
            return os.stat_result((bits,) + tuple(st)[1:])
        with mock.patch.object(h.os, "stat", fake):
            out = list(h.harden(self.root))
        self.assertEqual(len(out), 3, out)
        self.assertIn("kptr_restrict", out[0])
        self.assertIn("/etc/group", out[1])
        self.assertTrue(out[2].endswith("sudo: deploy"))

    def test_sudo_forms(self):
        self.put("etc/sudoers", "root ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n")
        self.put("etc/sudoers.d/b", "a2 ALL=(ALL) NOPASSWD:SETENV: ALL\n"
                                    "a3 ALL=(ALL) \\\n   NOPASSWD: ALL\n"
                                    "Defaults:a4 !authenticate\n"
                                    "Cmnd_Alias EVERY = ALL\na5 ALL=(ALL) NOPASSWD: EVERY\n"
                                    "a7 ALL=(ALL) NOPASSWD: ALL, !/usr/bin/passwd\n"
                                    "ok1 ALL=(ALL) NOPASSWD: /usr/bin/apt, PASSWD: ALL\n"
                                    "Defaults env_reset\n# a9 ALL=(ALL) NOPASSWD: ALL\n")
        out = sorted(list(h.sudo_rules(self.root)))
        self.assertEqual(out, ["Full root without a password through sudo: a2", "Full root without a password through sudo: a3",
                               "Full root without a password through sudo: a5", "Full root without a password through sudo: a7",
                               "sudo asks no password at all (Defaults !authenticate): Defaults:a4"])

    @unittest.skipIf(os.name == "nt", "Windows has no write bits for group and other: every file reads as writable")
    def test_dropin_and_owner(self):
        self.put("etc/systemd/system/x.service.d/override.conf", "x\n")
        os.chmod(os.path.join(self.root, "etc/systemd/system/x.service.d/override.conf"), 0o666)
        self.put("etc/systemd/system/good.service", "x\n")
        out = list(h.harden(self.root))
        self.assertEqual(out, ["Others can change a service setting file (chmod go-w): /etc/systemd/system/x.service.d/override.conf"])
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            os.chown(os.path.join(self.root, "etc/systemd/system/good.service"), 65534, 65534)
            self.assertIn("A system start-up or sudo file is owned by another account (chown root): /etc/systemd/system/good.service",
                          list(h.harden(self.root)))

    def test_empty_root(self):
        self.assertEqual(list(h.harden(self.root)), [])
        self.assertIsNone(h.logs(self.root))   # no log at all: the rules did not run, which the caller says
        self.put("var/log/auth.log", "")
        self.assertEqual(h.logs(self.root), [])   # an empty log just after a rotation is a quiet log

    def test_each_root_sign_in_is_its_own_finding(self):
        one = S + "sshd[1]: Accepted password for root from 198.51.100.7 port 1 ssh2\n"
        two = "Dec 27 08:00:00 box sshd[1]: Accepted password for root from 198.51.100.7 port 1 ssh2\n"
        self.put("var/log/auth.log", one)
        first = h.logs(self.root)
        self.put("var/log/auth.log", one + two)
        self.assertEqual(len([x for x in h.logs(self.root) if "root signed in" in x]), 2)
        self.assertTrue(set(first) < set(h.logs(self.root)))

    def test_rotated_log_is_read(self):
        self.put("var/log/auth.log.1", S + "sshd[1]: Accepted password for root from 198.51.100.7 port 1 ssh2\n")
        self.put("var/log/auth.log", "")
        self.assertIn("root signed in", "\n".join(h.logs(self.root)))
        os.rename(os.path.join(self.root, "var/log/auth.log.1"), os.path.join(self.root, "var/log/secure-20261226"))
        os.rename(os.path.join(self.root, "var/log/auth.log"), os.path.join(self.root, "var/log/secure"))
        self.assertIn("root signed in", "\n".join(h.logs(self.root)))

    def test_odd_formats(self):
        msg = "Accepted password for root from 198.51.100.7 port 1 ssh2"
        for line in ("<38>1 2026-12-26T10:00:00+10:00 box sshd 1 - - " + msg + "\n",
                     "<38>1 2026-12-26T10:00:00+10:00 box sshd 1 - [x a=\"]\"] " + msg + "\n",
                     "<38>" + S + "sshd[1]: " + msg + "\n",
                     S + "sshd[1]: " + msg + "\r\n",
                     "\0" * 300 + S + "sshd-auth[1]: " + msg + "\n",
                     S + "sshd[1]: Accepted keyboard-interactive/pam for root from 198.51.100.7 port 1 ssh2\n",
                     S + "sshd[1]: Accepted password for root from fe80::1%eth0 port 1 ssh2\n"):
            self.put("var/log/auth.log", line)
            self.assertIn("root signed in", "\n".join(h.logs(self.root)), repr(line))

    def test_many_findings_keep_the_sign_in(self):
        brute = "".join((S + "sshd[1]: Failed password for bob from 2001:db8::%x port 1 ssh2\n" % n) * 20 for n in range(1, 60))
        self.put("var/log/auth.log", brute + S + "sshd[1]: Accepted password for root from 198.51.100.7 port 1 ssh2\n")
        out = h.logs(self.root)
        self.assertEqual(len(out), 51)   # 49 listed and one line that counts the 10 left out
        self.assertIn("root signed in", out[0])
        self.assertEqual(out[-1], "Log: 10 more log findings not listed")

    def test_flood_after_sign_in(self):
        flood = S + "sshd[1]: Connection closed by 10.0.0.1 port 22 [preauth]\n"
        self.put("var/log/auth.log", S + "sshd[1]: Accepted password for root from 198.51.100.7 port 1 ssh2\n" +
                 flood * (6 * 1024 * 1024 // len(flood)))
        self.assertIn("root signed in", "\n".join(h.logs(self.root)))

    def test_journal_only(self):
        def run(cmd, **k):
            return mock.Mock(returncode=0, stderr=b"", stdout=b"-- Boot x --\n2026-12-26T10:00:00+1000 box sshd[1]: "
                             b"Accepted password for root from 198.51.100.7 port 1 ssh2\n")
        with mock.patch.object(h.shutil, "which", return_value="/bin/journalctl"), \
                mock.patch.object(h.subprocess, "run", run), mock.patch.object(h, "at", lambda r, p: os.path.join(self.root, p)):
            self.assertIn("root signed in", "\n".join(h.logs("/")))
        denied = mock.Mock(returncode=0, stdout=b"", stderr=b"Hint: You are currently not seeing messages from other users")
        with mock.patch.object(h.shutil, "which", return_value="/bin/journalctl"), \
                mock.patch.object(h.subprocess, "run", return_value=denied), \
                mock.patch.object(h, "at", lambda r, p: os.path.join(self.root, p)):
            self.assertIsNone(h.logs("/"))


if __name__ == "__main__":
    unittest.main()
