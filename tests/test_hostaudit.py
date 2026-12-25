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

    def test_empty_root(self):
        self.assertEqual(list(h.harden(self.root)) + h.logs(self.root), [])


if __name__ == "__main__":
    unittest.main()
