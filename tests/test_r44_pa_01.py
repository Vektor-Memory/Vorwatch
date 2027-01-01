"""Many request values in one JavaScript handler, each used in one query: the check for early exits read from every
value's assignment to the end of the file, so the time grew with names times file size (60 KB took 7 seconds, 1 MB
about an hour). Synthetic code only."""
import importlib.machinery
import importlib.util
import os
import signal
import sys
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("vcr_pa01", os.path.join(BIN, "vorwatch-coderules"))
cr = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(cr)

HEAD = "const express = require('express');\nconst app = express();\napp.get('/x', (req, res) => {\n"


def timed(text, limit):
    def slow(*_):
        raise TimeoutError
    if hasattr(signal, "SIGALRM"):
        signal.signal(signal.SIGALRM, slow)
        signal.alarm(limit)
    began = time.monotonic()
    try:
        return [f for f in cr.check_file("/tmp/app.js", text) if f[0] == "sqli"], time.monotonic() - began
    finally:
        if hasattr(signal, "SIGALRM"):
            signal.alarm(0)


class Speed(unittest.TestCase):
    def test_many_names_each_used_once(self):
        n = 2500
        text = HEAD + "".join("  const v%d = req.query.q%d;\n  db.query(v%d);\n" % (i, i, i) for i in range(n)) + "});\n"
        try:
            found, took = timed(text, 8)
        except TimeoutError:
            self.fail("took over 8 s")
        self.assertLess(took, 8)
        self.assertEqual(len(found), n)

    def test_names_at_the_top_queries_at_the_bottom(self):
        n = 2000
        text = HEAD + "".join("  const v%d = req.query.q%d;\n" % (i, i) for i in range(n)) + \
            "".join("  db.query(v%d);\n" % i for i in range(n)) + "});\n"
        try:
            found, took = timed(text, 8)
        except TimeoutError:
            self.fail("took over 8 s")
        self.assertLess(took, 8)
        self.assertEqual(len(found), n)


def redirects(text):
    return [line for rule, _, line in cr.js_flows(text) if rule == "redirect"]


GUARD = "  if (!to.startsWith('/') || to.startsWith('//')) return;\n"


class SameAnswers(unittest.TestCase):
    def test_checked_value_is_cleared(self):
        self.assertEqual(redirects(HEAD + "  const to = req.query.to;\n" + GUARD + "  res.redirect(to);\n});\n"), [])

    def test_added_to_after_the_check(self):
        self.assertEqual(len(redirects(HEAD + "  let to = req.query.to;\n" + GUARD + "  to += req.query.more;\n  res.redirect(to);\n});\n")), 1)

    def test_unpacked_again_after_the_check(self):
        self.assertEqual(len(redirects(HEAD + "  let to = req.query.to;\n" + GUARD + "  const { a, to } = req.body;\n  res.redirect(to);\n});\n")), 1)

    def test_block_closed_after_the_check(self):
        text = HEAD + "  if (x) {\n    const to = req.query.to;\n  " + GUARD + "  }\n  res.redirect(to);\n});\n"
        self.assertEqual(len(redirects(text)), 1)

    def test_strings_with_braces_do_not_close_the_block(self):
        text = HEAD + "  const to = req.query.to;\n" + GUARD + "  const s = '}}} let { to } = 1';\n  res.redirect(to);\n});\n"
        self.assertEqual(redirects(text), [])


if __name__ == "__main__":
    unittest.main()
