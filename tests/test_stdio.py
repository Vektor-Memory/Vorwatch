#!/usr/bin/env python3
"""a page load in a stdio-only AI tool server is medium; anything that listens stays high."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import types
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("vwa", os.path.join(BIN, "vorwatch-appscan"))
vwa = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwa", loader))
loader.exec_module(vwa)

STDIO = "const t = new StdioServerTransport();\nconst { load } = require('./load.js');\n"


class Stdio(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def put(self, name, text):
        p = os.path.join(self.tmp.name, name)
        with open(p, "w") as f:
            f.write(text)
        return p

    def sevs(self, *paths):
        finds = [("code", "HIGH", p + ":1", "input chooses what this server or its browser loads [headless browser]") for p in paths]
        scan = types.SimpleNamespace(finds=finds, notes={}, tries={})
        vwa.lower_stdio(scan)
        return [f[1] for f in scan.finds]

    def test_stdio_server_and_its_helper_are_medium(self):
        a, b = self.put("server.js", STDIO), self.put("load.js", "page.goto(url)\n")
        self.assertEqual(self.sevs(a, b), ["MEDIUM", "MEDIUM"])

    def test_a_listener_keeps_it_high(self):
        self.put("server.js", STDIO)
        b = self.put("load.js", "page.goto(url)\n")
        self.put("web.js", "require('./load'); app.listen(3000)\n")
        c = self.put("own.js", STDIO + "http.createServer(f).listen(1)\n")
        self.assertEqual(self.sevs(b, c), ["HIGH", "HIGH"])

    def test_an_unrelated_file_stays_high(self):
        self.put("server.js", "new StdioServerTransport()\n")
        self.assertEqual(self.sevs(self.put("other.js", "page.goto(url)\n")), ["HIGH"])


if __name__ == "__main__":
    unittest.main()
