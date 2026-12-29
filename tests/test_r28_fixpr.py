#!/usr/bin/env python3
"""vorwatch-fixpr: Gradle version catalogs and exact pins in pyproject.toml. No outside network."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_fixpr as base
from test_fixpr import pr

NAME = "com.example:lib"


def run(edit, files, path, name, old="1.0.0", new="1.0.1", eco=None):
    eco = eco or ("Maven" if ":" in name else "PyPI")
    out = edit(files.get, path, name, old, new, None)
    assert pr.proven(path, files[path], out[path], eco, name, old, new), out[path]
    return out[path]


class Catalog(unittest.TestCase):
    PATH = "gradle/libs.versions.toml"

    def edit(self, text, **more):
        return run(pr.edit_catalog, {self.PATH: text, **more}, self.PATH, NAME)

    def refused(self, text, why, more=None):
        with self.assertRaisesRegex(pr.Refuse, why):
            pr.edit_catalog({self.PATH: text, **(more or {})}.get, self.PATH, NAME, "1.0.0", "1.0.1", None)

    def test_each_way_of_writing_it_changes_only_the_version(self):
        for text in ('[libraries]\nlib = "com.example:lib:1.0.0"  # 1.0.0\n',
                     '[libraries]\r\nlib = { module = "com.example:lib", version = "1.0.0" }\r\n',
                     "[libraries]\nlib = { group = 'com.example', name = 'lib', version = '1.0.0' }\n",
                     '[versions]\nv = "1.0.0" # keep\n[libraries]\nlib = { module = "com.example:lib", version.ref = "v" }\n',
                     '[versions]\nv = "1.0.0"\nother = "1.0.0"\n[libraries]\nlib = { module = "com.example:lib", version = { ref = "v" } }\n'):
            got = self.edit(text)
            want = text.replace("1.0.0", "1.0.1", 1) if "other" in text or "# 1.0.0" in text else text.replace("1.0.0", "1.0.1")
            self.assertEqual(got, want)

    def test_shared_version_name_is_refused(self):
        self.refused('[versions]\nv = "1.0.0"\n[libraries]\nlib = { module = "com.example:lib", version.ref = "v" }\n'
                     'two = { module = "com.example:two", version.ref = "v" }\n', "used by other")
        self.refused('[versions]\nv = "1.0.0"\n[libraries]\nlib = { module = "com.example:lib", version.ref = "v" }\n'
                     '[plugins]\np = { id = "x", version.ref = "v" }\n', "used by other")

    def test_lock_and_checksum_files_are_refused(self):
        text = '[libraries]\nlib = "com.example:lib:1.0.0"\n'
        for file in ("gradle.lockfile", "gradle/gradle.lockfile", "gradle/verification-metadata.xml"):
            self.refused(text, "again", {file: "x"})


class Pyproject(unittest.TestCase):
    def edit(self, text, name="Django"):
        return run(pr.edit_pyproject, {"pyproject.toml": text}, "pyproject.toml", name)

    def test_project_and_group_tables(self):
        text = ('[build-system]\nrequires = ["django==1.0.0"]\n[project]\nname = "a"\ndependencies = [\n'
                '  "django[argon2] == 1.0.0 ; python_version > \'3\'",  # "django==1.0.0"\n  "flask==1.0.0",\n]\n'
                '[project.optional-dependencies]\nx = ["Django==1.0.0"]\n[dependency-groups]\ndev = ["django==1.0.0"]\n')
        want = (text.replace("== 1.0.0 ;", "== 1.0.1 ;").replace('x = ["Django==1.0.0', 'x = ["Django==1.0.1')
                .replace('dev = ["django==1.0.0', 'dev = ["django==1.0.1'))
        self.assertEqual(self.edit(text), want)

    def test_poetry_tables(self):
        for spec in ('"1.0.0"', '"==1.0.0"', '{ version = "1.0.0", extras = ["a"] }', '{extras = ["a"], version = "==1.0.0"}'):
            text = '[tool.poetry.dependencies]\npython = "^3.9"\ndjango = %s  # 1.0.0\n' % spec
            self.assertEqual(self.edit(text), text.replace("1.0.0", "1.0.1", 1))

    def test_ranges_longer_versions_and_locks_are_refused(self):
        for text in ('[project]\ndependencies = ["django>=1.0.0"]\n', '[project]\ndependencies = ["django==1.0.0.post1"]\n',
                     '[tool.poetry.dependencies]\ndjango = "^1.0.0"\n', '[tool.other]\ndependencies = ["django==1.0.0"]\n'):
            with self.assertRaisesRegex(pr.Refuse, "exactly"):
                pr.edit_pyproject({"pyproject.toml": text}.get, "pyproject.toml", "django", "1.0.0", "1.0.1", None)
        for lock in ("uv.lock", "sub/poetry.lock", "pdm.lock", "Pipfile.lock", "pylock.toml"):
            files = {"sub/pyproject.toml": '[project]\ndependencies = ["django==1.0.0"]\n', lock: "x"}
            with self.assertRaisesRegex(pr.Refuse, "made again"):
                pr.edit_pyproject(files.get, "sub/pyproject.toml", "django", "1.0.0", "1.0.1", None)


class Flow(base.Base):
    def test_diff_only_then_one_pull_request(self):
        self.write("pyproject.toml", '[project]\nname = "a"\nversion = "1"\ndependencies = ["django==3.0.1"]\n')
        self.vulns = {("django", "3.0.1"): {"GHSA-aaaa-bbbb-cccc": "3.0.9"}}
        self.publish()
        code, out = self.run_it("--repo", "me/app")
        self.assertEqual(code, 0, out)
        self.assertIn('+dependencies = ["django==3.0.9"]', out)
        self.assertEqual((self.writes(), self.branches()), ([], ["main"]))
        plan = out.split("Plan id: ")[1].split()[0]
        code, out = self.run_it("--repo", "me/app", "--open", plan)
        self.assertEqual(code, 0, out)
        self.assertEqual(self.git("--git-dir", self.bare, "diff", "--numstat", "main", "vorwatch/fix-" + plan).split(),
                         ["1", "1", "pyproject.toml"])


if __name__ == "__main__":
    unittest.main()
