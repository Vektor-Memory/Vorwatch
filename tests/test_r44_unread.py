#!/usr/bin/env python3
"""Host checks: an unreadable file is said, never read as clean; an ICMP allow rule opens no port."""
import importlib.machinery
import importlib.util
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


class Unread(unittest.TestCase):
    def test_sudoers_not_readable(self):
        h = load("vorwatch-hostaudit")
        real = os.open

        def deny(path, *a, **k):
            if "sudoers" in str(path):
                raise PermissionError(13, "denied")
            return real(path, *a, **k)

        with tempfile.TemporaryDirectory() as root:
            os.mkdir(os.path.join(root, "etc"))
            with io.open(os.path.join(root, "etc", "sudoers"), "w") as f:
                f.write("x")
            with mock.patch.object(h.os, "open", deny):
                out = list(h.sudo_rules(root))
        self.assertIn("Sudo rules were not checked (run as root): /etc/sudoers", out)

    def test_listening_ports_not_readable(self):
        r = load("vorwatch-runtime")
        run = r.vwp.Run()
        with tempfile.TemporaryDirectory() as root:
            run.sys_root = root
            r.processes(run)
        self.assertTrue(any("listening ports could not be read" in str(e) for e in run.errors), run.errors)

    def test_image_lockfile_not_readable(self):
        s = load("vorwatch-imagescan")
        notes = set()
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(s.parse("app/package-lock.json", b"{ broken", notes, tmp), [])
        self.assertTrue(any("app/package-lock.json" in n for n in notes), notes)

    def test_azure_icmp_is_not_every_port(self):
        c = load("vorwatch-cloudposture")

        def rule(protocol):
            return {"name": protocol, "direction": "Inbound", "access": "Allow", "protocol": protocol,
                    "sourceAddressPrefix": "*", "destinationPortRange": "*"}

        class Cli:
            def get(self, command, extra=(), label="", absent=()):
                return [{"name": "g", "securityRules": [rule("Icmp"), rule("Tcp")]}] if command == "network nsg list" else []

        run = c.vwp.Run()
        c.check_azure(Cli(), run)
        self.assertEqual(len(run.finds), 1, run.finds)


if __name__ == "__main__":
    unittest.main()
