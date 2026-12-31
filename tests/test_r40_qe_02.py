"""qe-02: a reflected Origin that is first checked against an allow-list is not open CORS."""
#!/usr/bin/env python3
import importlib.machinery
import importlib.util
import os
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
loader = importlib.machinery.SourceFileLoader("vorwatch_coderules", os.path.join(ROOT, "bin", "vorwatch-coderules"))
cr = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(cr)

FINE = [
    ("js", "if (ALLOWED.includes(req.headers.origin)) {\n  res.setHeader('Access-Control-Allow-Origin', req.headers.origin);\n  res.setHeader('Access-Control-Allow-Credentials', 'true');\n}"),
    ("js", "const origin = req.headers.origin;\nif (allowed.has(origin)) {\n  res.setHeader('Access-Control-Allow-Origin', req.headers.origin);\n  res.setHeader('Access-Control-Allow-Credentials', 'true');\n}"),
    ("php", "if (in_array($_SERVER['HTTP_ORIGIN'], $allowed, true)) {\n    header('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN']);\n    header('Access-Control-Allow-Credentials: true');\n}"),
]
STILL = [
    ("js", "res.setHeader('Access-Control-Allow-Origin', req.headers.origin);\nres.setHeader('Access-Control-Allow-Credentials', 'true');"),
    ("js", "if (req.headers.origin !== undefined) {\n  res.setHeader('Access-Control-Allow-Origin', req.headers.origin);\n  res.setHeader('Access-Control-Allow-Credentials', 'true');\n}"),
    ("php", "if (isset($_SERVER['HTTP_ORIGIN'])) {\n    header('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN']);\n    header('Access-Control-Allow-Credentials: true');\n}"),
    ("js", "app.use(cors({ origin: true, credentials: true }));"),
]


class CorsAllowList(unittest.TestCase):
    def test_fine(self):
        for lang, code in FINE:
            with self.subTest(code=code):
                self.assertNotIn("cors", [r for r, _ in cr.common_weak(code, lang)])

    def test_still_flagged(self):
        for lang, code in STILL:
            with self.subTest(code=code):
                self.assertIn("cors", [r for r, _ in cr.common_weak(code, lang)])


if __name__ == "__main__":
    unittest.main()
