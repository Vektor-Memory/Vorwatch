"""JavaScript: a host check that leaves early only makes the address safe where it still holds. A check inside
another function, a callback or an if that has closed, or a host changed after the check, must not hide the request."""
import os
import sys
import time
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_js_checked_scope import cr  # noqa: E402

TEXT = ("const HOSTS = new Set(['a.example']);\napp.get('/a', (req, res) => {\n  const url = new URL(req.query.u);\n%s\n"
        "  fetch(url);\n});\n")
CHECK = "if (!HOSTS.has(url.hostname)) { return res.end(); }"
OPEN = ["  [1].forEach(() => { %s });" % CHECK, "  function chk() { %s }" % CHECK, "  if (strict) { %s }" % CHECK,
        "  %s\n  url.hostname = req.query.h;" % CHECK, "  %s\n  url.host = req.query.h;" % CHECK]
SHUT = ["  " + CHECK, "  " + CHECK + "\n" + "".join("  if (x%d) { %s }\n" % (i, CHECK) for i in range(12)), "  if (!HOSTS.has(url.hostname)) return res.end('}');", "  %s\n  if (x) { y(); }" % CHECK]


def ssrf(text):
    return [line for rule, _, line in cr.js_flows(text) if rule == "ssrf"]


class HostCheckScope(unittest.TestCase):
    def test_scope(self):
        for body, want in [(b, True) for b in OPEN] + [(b, False) for b in SHUT]:
            with self.subTest(code=body):
                self.assertEqual(bool(ssrf(TEXT % body)), want)

    def test_many_checks_fast(self):
        body = "".join("  if (x%d) { %s }\n  fetch(url);\n" % (i, CHECK) for i in range(1200))
        start = time.time()
        self.assertEqual(len(ssrf(TEXT % body)), 1201)
        self.assertLess(time.time() - start, 2)


if __name__ == "__main__":
    unittest.main()
