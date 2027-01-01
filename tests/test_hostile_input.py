#!/usr/bin/env python3
"""hostile input for the ignore comment and vorwatch agents"""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


A, I = load("vorwatch-agentaudit"), load("vorwatch-ignore")
FAKE = "sk-" + "Z" * 24


class RedTeam(unittest.TestCase):
    def test_wrapped_shells_and_tokens_in_addresses(self):
        for entry in ({"command": "bash", "args": ["-lc", "x"]}, {"command": "env", "args": ["A=1", "sudo", "x"]},
                      {"url": "https://" + FAKE + "@h.example/x"}, {"url": "https://h.example/" + FAKE}):
            found = str(A.inspect(entry, "/home/u"))
            self.assertNotEqual("[]", found, entry.get("command"))
            self.assertNotIn(FAKE, found)

    def test_toml_over_several_lines(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "config.toml")
            with open(path, "w") as f:
                f.write('[ mcp_servers.a ]\ncommand = "bash"\nargs = [\n  "-c",\n  "x",\n]\n')
            self.assertEqual(["-c", "x"], A.toml_entries(path)["a"]["args"])

    def test_hostile_text_is_quick(self):
        start = time.time()
        I.directives("/* " * 60000 + "vorwatch:ignore x", ".js")
        I.directives('"\\' * 60000 + "vorwatch:ignore x", ".js")
        A.inspect({"command": "curl " * 200000}, "/h")
        self.assertLess(time.time() - start, 20)

    def test_token_in_reason_is_not_repeated(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.py")
            with open(path, "w") as f:
                f.write("x(a)  # vorwatch:ignore " + FAKE + "\n")
            ignores = I.Ignores()
            self.assertFalse(ignores.covers(path + ":1", "thing"))
            self.assertNotIn(FAKE, str(ignores.notes()))


if __name__ == "__main__":
    unittest.main()
