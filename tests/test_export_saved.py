#!/usr/bin/env python3
"""vorwatch export holds every saved finding, library rows in their own columns; one action per thing to fix"""
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest

BIN = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "bin")
CODE = "FIND\tcode\tHIGH\t/srv/app/server.js:3\tuser input runs as a command\tanyone can run commands\tdo not use exec\n"
LIBS = "".join("FIND\tnpm\ttar\t7.0.0\tGHSA-aaaa-bbbb-ccc%d\tHIGH\t7.5.%d\t/srv/app/package-lock.json\n" % (i, i) for i in range(3))
SECRETS = "".join("FIND\tsecrets\tMEDIUM\t/home/u/old/%s!k.js:1\tmay contain a key\teveryone\tremove it\n" % n for n in ("a.tgz", "b.tgz"))


def run(args, data):
    env = dict(os.environ, VORWATCH_DIR=data)
    return subprocess.run([sys.executable] + args, stdin=subprocess.DEVNULL, capture_output=True, text=True, env=env)


class Saved(unittest.TestCase):
    def setUp(self):
        self.data = tempfile.mkdtemp()
        for name, text in (("app-raw.txt", CODE), ("libs-findings.txt", LIBS), ("extra-raw.txt", SECRETS)):
            with open(os.path.join(self.data, name), "w") as f:
                f.write(text)

    def test_every_saved_finding_is_exported(self):
        r = run([os.path.join(BIN, "vorwatch-export"), "json"], self.data)
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = [json.loads(line) for line in r.stdout.splitlines()]
        self.assertEqual(len(rows), 6, r.stdout)
        library = [x for x in rows if x["check"] == "libs"]
        self.assertEqual([(x["severity"], x["where"]) for x in library], [("HIGH", "/srv/app/package-lock.json")] * 3)

    def test_nothing_saved_is_not_success(self):
        r = run([os.path.join(BIN, "vorwatch-export"), "json"], tempfile.mkdtemp())
        self.assertEqual((r.returncode, r.stdout), (1, ""))

    def test_one_line_for_each_cause_of_a_gap(self):
        loader = importlib.machinery.SourceFileLoader("vwg", os.path.join(BIN, "vorwatch-gcommon"))
        vwg = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwg", loader))
        loader.exec_module(vwg)
        got = vwg.group_gaps(["code: some folders under /home could not be read (first: /home/opc)",
                              "env: some folders could not be read (first: /home/opc)",
                              "chain: an input scan was incomplete: code some folders under /home could not be read (first: /home",
                              "runtime: an input scan was incomplete: secrets: time limit reached",
                              "cloud: VORWATCH_GCP_TOKEN is not set or is not a key or token"])
        self.assertEqual(got[:2], ["code, env: some folders could not be read (first: /home/opc)", "secrets: time limit reached"])
        self.assertEqual(len(got), 3)
        self.assertIn("VORWATCH_GCP_TOKEN", got[2])

    def test_system_packages_are_not_this_servers_web_application(self):
        def load(name):
            loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
            module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
            loader.exec_module(module)
            return module
        conf, risk = load("vorwatch-confscan"), load("vorwatch-deprisk")
        found = lambda line: [k for k, _ in conf.systemd("[Service]\nExecStart=%s\n" % line) if k == "s-root"]
        self.assertEqual(found("/usr/bin/python3 /usr/lib/ubuntu-advantage/reboot_cmds.py"), [])
        self.assertEqual(found("/usr/bin/python3 /srv/app/server.py"), ["s-root"])
        self.assertEqual(found("/usr/bin/node /usr/lib/node_modules/n8n/bin/n8n"), ["s-root"])
        self.assertIsNone(risk.squat("npm", "sqlite"))
        self.assertIsNotNone(risk.squat("npm", "expresss"))

    def test_one_action_for_each_thing_to_fix(self):
        r = run([os.path.join(BIN, "vorwatch-review"), "evidence", "--format", "text"], self.data)
        self.assertIn("3 thing(s) to fix", " ".join(r.stdout.split()), r.stderr)
        self.assertIn("3 advisories", " ".join(r.stdout.split()))


if __name__ == "__main__":
    unittest.main()
