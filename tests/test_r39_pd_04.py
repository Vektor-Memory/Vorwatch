#!/usr/bin/env python3
"""fix-pr, uv.lock: an override or constraint set in uv.toml (not pyproject.toml) is written into the lock's [manifest].
A bump past it is not safe: the lock no longer matches the settings. No network."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_r37_locks as t

pr = t.pr


@unittest.skipUnless(t.tomllib, "needs Python 3.11")
class UvManifestPins(t.Uv):
    def test_override_in_manifest_refused(self):
        self.pypi("dep", "1.0.0")
        self.pypi("dep", "1.0.1")
        for key in ("overrides", "constraints"):
            files = self.files()
            files["uv.lock"] = files["uv.lock"].replace(
                '\n\n[[package]]\nname = "a"',
                '\n\n[manifest]\n%s = [{ name = "dep", specifier = "==1.0.0" }]\n\n[[package]]\nname = "a"' % key, 1)
            files["uv.toml"] = '%s = ["dep==1.0.0"]\n' % ("override-dependencies" if key == "overrides" else "constraint-dependencies")
            self.refused(pr.edit_uv, files, "uv.lock", "dep", "choose versions")

    def test_plain_still_changed(self):
        self.pypi("dep", "1.0.0")
        self.pypi("dep", "1.0.1")
        self.change(pr.edit_uv, self.files(), "uv.lock", "dep", "PyPI")


if __name__ == "__main__":
    unittest.main()
