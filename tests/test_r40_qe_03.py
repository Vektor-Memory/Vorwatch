"""qe-03: a delay, lifetime or count named after a token is not a predictable secret."""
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
    ("php", "$tokenTtl = 3600 + mt_rand(0, 300);"),
    ("ruby", "token_refresh_jitter = rand(30)"),
    ("java", "long tokenRefreshDelay = base + (long) (Math.random() * jitter);"),
    ("java", "int tokenRetryBackoffMs = new Random().nextInt(500);"),
]
STILL = [
    ("php", "$reset_token = md5(uniqid());"),
    ("php", "$adminToken = rand();"),
    ("ruby", "@reset_token ||= rand(10**6).to_s"),
    ("java", "long token = new Random().nextLong();"),
]


class WeakRandNumbers(unittest.TestCase):
    def test_fine(self):
        for lang, code in FINE:
            with self.subTest(code=code):
                self.assertNotIn("weakrand", [r for r, _ in cr.common_weak(code, lang)])

    def test_still_flagged(self):
        for lang, code in STILL:
            with self.subTest(code=code):
                self.assertIn("weakrand", [r for r, _ in cr.common_weak(code, lang)])


if __name__ == "__main__":
    unittest.main()
