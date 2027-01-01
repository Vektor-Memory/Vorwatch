#!/usr/bin/env python3
"""round 31, part xc: vorwatch-fixpr keeps poetry.lock tables after a one-line "files = []", and changes quoted versions
in pnpm-lock.yaml. Stand-ins only, no network."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_fixpr_more as more
from test_fixpr_more import pr

LOCK = '''[[package]]
name = "lib"
version = "1.0.0"
optional = false
python-versions = ">=3.8"
files = []

[package.dependencies]
dep = [
    {version = ">=1", markers = "python_version < \\"3.11\\""},
    {version = ">=1.2", markers = "python_version >= \\"3.11\\""},
]

[metadata]
content-hash = "x"
'''


def pypi(kind, path, name, raw=False):
    v = path.split("/")[3]
    return {"info": {"name": "lib", "version": v, "requires_dist": ["dep>=1"], "requires_python": ">=3.8"},
            "urls": [{"filename": "lib-%s.tar.gz" % v, "digests": {"sha256": "a" * 64}}]}


@unittest.skipIf(sys.version_info < (3, 11), "needs tomllib")
class PoetryEmptyFiles(unittest.TestCase):
    def setUp(self):
        real = pr.public
        pr.public = pypi
        self.addCleanup(setattr, pr, "public", real)

    def check(self, text):
        import tomllib
        files = {"poetry.lock": text, "pyproject.toml": '[tool.poetry.dependencies]\nlib = "^1.0"\n'}
        out = pr.edit_poetry(files.get, "poetry.lock", "lib", "1.0.0", "1.0.1", None)["poetry.lock"]
        got, was = tomllib.loads(out)["package"][0], tomllib.loads(text)["package"][0]
        self.assertEqual(got["version"], "1.0.1")
        self.assertEqual(got.get("dependencies"), was.get("dependencies"))
        self.assertEqual(got["files"], [{"file": "lib-1.0.1.tar.gz", "hash": "sha256:" + "a" * 64}])

    def test_tables_after_an_empty_list_stay(self):
        for text in (LOCK, LOCK.replace("\n", "\r\n"),
                     LOCK.replace("files = []", 'files = [{file = "lib-1.0.0.tar.gz", hash = "sha256:%s"}]' % ("b" * 64))):
            self.check(text)


class PnpmQuoted(unittest.TestCase):
    def test_quoted_versions_change_too(self):
        ask = lambda n, v: more.npm(n, v) if n == "lib" else more.registry(
            {("top", "2.0.0"): more.npm("top", "2.0.0", dependencies={"lib": "^1.0.0"})})(n, v)
        for a, b in (("      lib: 1.0.0", "      lib: '1.0.0'"), ("        version: 1.0.0", '        version: "1.0.0"')):
            text = more.PNPM.replace(a, b)
            out = more.change(pr.edit_pnpm, {"pnpm-lock.yaml": text}, "pnpm-lock.yaml", "lib", "npm", ask=ask)["pnpm-lock.yaml"]
            self.assertIn(b.replace("1.0.0", "1.0.1"), out)
            self.assertNotRegex(out, r"(?m)(lib@|lib: ['\"]?|version: ['\"]?)1\.0\.0")


if __name__ == "__main__":
    unittest.main()
