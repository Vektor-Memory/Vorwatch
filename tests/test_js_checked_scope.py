"""A check made on one value must not clear a later value that happens to have the same name."""
import importlib.machinery
import importlib.util
import os
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
loader = importlib.machinery.SourceFileLoader("cr", os.path.join(ROOT, "bin", "vorwatch-coderules"))
cr = importlib.util.module_from_spec(importlib.util.spec_from_loader("cr", loader))
loader.exec_module(cr)

FIRST = ("const HOSTS = new Set(['a.example']);\napp.get('/a', (req, res) => {\n  const url = new URL(req.query.u);\n"
         "  if (!HOSTS.has(url.hostname)) { return res.end('}'); }\n  fetch(url);\n%s});\n")


def lines(second, inside=""):
    return [line for rule, _, line in cr.js_flows(FIRST % inside + second) if rule == "ssrf"]


class Scope(unittest.TestCase):
    def test_checked_value_is_left_alone(self):
        self.assertEqual(lines(""), [])

    def test_another_handler_unpacks_the_name(self):
        self.assertEqual(len(lines("app.get('/b', (req, res) => {\n  const { url } = req.query;\n  fetch(url);\n});\n")), 1)

    def test_another_function_takes_the_name(self):
        self.assertEqual(len(lines("app.get('/b', (req, res) => {\n  for (const url of req.body.list) {\n    fetch(url);\n  }\n});\n")), 1)

    def test_added_to_after_the_check(self):
        self.assertEqual(len(lines("", "  url += req.query.more;\n  fetch(url);\n")), 1)


if __name__ == "__main__":
    unittest.main()
