#!/usr/bin/env python3
"""fix-pr, Gemfile.lock: a GEM section with more than one remote (written by older Bundler for several global sources)
does not say which source gave a gem. It must be refused before the gem name goes to rubygems.org. No network."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_fixpr_more as m

pr = m.pr


class GemsSeveralRemotes(unittest.TestCase):
    def setUp(self):
        self.calls, real = [], pr.public
        self.addCleanup(setattr, pr, "public", real)

        def public(kind, path, name, raw=False):
            self.calls.append((kind, name))
            v = path.rsplit("/", 1)[-1][:-5]
            return {"name": "lib", "version": v, "platform": "ruby", "sha": ("b" if v == "1.0.0" else "a") * 64,
                    "dependencies": {"runtime": [{"name": "dep", "requirements": "~> 1.0"}]}}
        pr.public = public

    def test_private_remote_first(self):
        text = m.GEMS.replace("  remote: https://rubygems.org/\n", "  remote: https://gems.corp.example/\n  remote: https://rubygems.org/\n")
        with self.assertRaisesRegex(pr.Refuse, "rubygems.org"):
            pr.edit_gemfile({"Gemfile.lock": text}.get, "Gemfile.lock", "lib", "1.0.0", "1.0.1", None)
        self.assertEqual(self.calls, [])

    def test_one_public_remote_still_changed(self):
        out = pr.edit_gemfile({"Gemfile.lock": m.GEMS}.get, "Gemfile.lock", "lib", "1.0.0", "1.0.1", None)["Gemfile.lock"]
        self.assertIn("lib (1.0.1)", out)


if __name__ == "__main__":
    unittest.main()
