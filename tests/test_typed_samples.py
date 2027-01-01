#!/usr/bin/env python3
"""A typed-out sample key, and a missing secret the code refuses to work without, are not HIGH findings."""
import importlib.machinery
import importlib.util
import os
import unittest

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


GUARDED = """
const secret = process.env.HOOK_SECRET || '';
const id = req.headers['id'] || '';
if (!secret || !id) {
  return res.status(401).json({});
}
"""


class Noise(unittest.TestCase):
    def test_counted_out_key(self):
        s = load("vorwatch-secrets2")
        self.assertTrue(s.counted_out("payload: 'export T=ghp_" + "123456789012345678901234567890123456'"))
        self.assertFalse(s.counted_out("T=ghp_" + "q7Rk2mXv9LpZ4tBn6HsW8cYd3FgJ5aQe1UoK"))
        self.assertFalse(s.counted_out("no key here 123456789"))

    def test_refused_without_the_secret(self):
        a = load("vorwatch-appscan")
        self.assertEqual(a.refused_without(GUARDED), {"HOOK_SECRET"})
        for bad in (GUARDED.replace("!secret || !id", "!secret && !id"),
                    GUARDED.replace("return res.status(401).json({});", "return next();"),
                    GUARDED.replace("const id", "sign(secret);\\nconst id"),
                    GUARDED + "hmac(process.env.HOOK_SECRET || '');\n",
                    "const secret = process.env.HOOK_SECRET || '';\nsign(secret);\n"):
            self.assertEqual(a.refused_without(bad), set(), bad)


if __name__ == "__main__":
    unittest.main()
