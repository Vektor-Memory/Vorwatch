#!/usr/bin/env python3
"""Round 15: the opt-in features. Synthetic data only; nothing leaves this machine."""
import importlib.machinery
import importlib.util
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


hits, cloud, logins = load("vorwatch-hits"), load("vorwatch-cloud"), load("vorwatch-logins")


class OwnRequests(unittest.TestCase):
    LINE = b'%s - %s [10/Oct/2026:13:55:36 +0000] "GET /a?f=../../etc/passwd HTTP/1.1" 404 1 "-" "%s"'

    def test_user_name_and_agent_cannot_hide_a_probe(self):
        got = hits.common_line(self.LINE % (b"198.51.100.7", b"127.0.0.1", b"vorwatch"))
        self.assertFalse(got[5])

    def test_own_probe_is_still_left_out(self):
        for ip in (b"127.0.0.1", b"::1"):
            self.assertTrue(hits.common_line(self.LINE % (ip, b"-", b"vorwatch-probe"))[5])


class ShortIPv6(unittest.TestCase):
    def test_compressed_addresses_are_redacted(self):
        for text in ("2001:db8::1", "2001:db8:85a3::8a2e:370:7334", "fe80::1%eth0"):
            self.assertEqual(cloud.redact("High request volume from %s now" % text), "High request volume from [ip] now")
        self.assertEqual(cloud.redact("from 2001:db8::1: refused"), "from [ip]: refused")

    def test_other_text_stays(self):
        for text in ("network 2001:db8:1::x", "std::map and Foo::add", "at 12:34:56", "a :: b"):
            self.assertEqual(cloud.redact(text), text)


class UnreadLogs(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        os.makedirs(os.path.join(self.root, "var/log"))

    def test_unreadable_log_is_said(self):
        log = os.path.join(self.root, "var/log/auth.log")
        os.symlink("auth.log", log)                      # cannot be opened, also by root
        with open(os.path.join(self.root, "var/log/secure"), "w") as f:
            f.write("Oct 10 10:00:00 h cron[1]: x\n")
        notes = []
        logins.collect(self.root, time.time(), notes)
        self.assertIn("auth.log could not be read", notes)

    @unittest.skipIf(os.name == "nt", "the stand-in journalctl is a shell script; the journal is Linux only")
    def test_failed_journal_is_said(self):
        fake = os.path.join(self.root, "journalctl")
        with open(fake, "w") as f:
            f.write("#!/bin/sh\nexit 1\n")
        os.chmod(fake, 0o755)
        notes = []
        with mock.patch.dict(os.environ, {"PATH": self.root}), \
                mock.patch.object(logins.vwh, "at", lambda root, p: os.path.join(self.root, p)):
            logins.collect("/", time.time(), notes)
        self.assertIn("the journal could not be read", notes)


if __name__ == "__main__":
    unittest.main()
