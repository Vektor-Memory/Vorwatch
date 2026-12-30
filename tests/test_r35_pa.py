#!/usr/bin/env python3
"""r35 pa: fix-pr Gradle and packages.config editors refuse where an edit would be wrong. Invented packages, no network."""
import importlib.machinery
import importlib.util
import os
import unittest

_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-fixpr")
_loader = importlib.machinery.SourceFileLoader("vw_fixpr_r35pa", _path)
P = importlib.util.module_from_spec(importlib.util.spec_from_loader("vw_fixpr_r35pa", _loader))
_loader.exec_module(P)


def run(edit, files, path, name):
    def read(p):
        return files.get(p)
    read.listing = lambda f: [p for p in files if os.path.dirname(p) == f]
    return edit(read, path, name, "1.0", "1.1", None)[path]


def config(text, **more):
    files = {"s/p/packages.config": text, "s/p/a.csproj": "<Project/>"}
    files.update(more)
    return run(P.edit_packages_config, files, "s/p/packages.config", "N")


class GradleOldLocks(unittest.TestCase):
    def test_per_configuration_lock_folder(self):
        for where in ("gradle/dependency-locks/compileClasspath.lockfile", "app/gradle/dependency-locks/x.lockfile"):
            with self.assertRaises(P.Refuse, msg=where):
                run(P.edit_gradle, {"app/build.gradle": "implementation 'g:a:1.0'\n", where: "g:a:1.0\n"}, "app/build.gradle", "g:a")
        self.assertIn("g:a:1.1", run(P.edit_gradle, {"app/build.gradle": "implementation 'g:a:1.0'\n",
                                                     "gradle/dependency-locks/README": ""}, "app/build.gradle", "g:a"))


class PackagesConfig(unittest.TestCase):
    def test_text_inside_another_attribute(self):
        with self.assertRaises(P.Refuse):
            config('<packages><package id="N" note=" version=\'1.0\'" version="2.0" /></packages>')
        with self.assertRaises(P.Refuse):
            config('<packages><package id="Other" note=" id=\'N\'" version="1.0" /></packages>')

    def test_other_element(self):
        with self.assertRaises(P.Refuse):
            config('<packages><package-x id="N" version="1.0"/></packages>')

    def test_allowed_versions(self):
        with self.assertRaises(P.Refuse):
            config('<packages><package id="N" version="1.0" allowedVersions="[1.0]" /></packages>')

    def test_normalized_folder_name(self):
        with self.assertRaises(P.Refuse):
            config('<packages><package id="N" version="1.0"/></packages>',
                   **{"s/p/a.csproj": "<HintPath>..\\packages\\N.1.0.0\\lib\\N.dll</HintPath>"})

    def test_still_edits(self):
        self.assertEqual(config("<packages><package targetFramework='net48' version='1.0' id='n' /></packages>"),
                         "<packages><package targetFramework='net48' version='1.1' id='n' /></packages>")
        out = config('\ufeff<packages>\r\n<package\n id="N"\tversion="1.0"/>\r\n<package id="N" version="1.0" targetFramework="net45"/></packages>')
        self.assertEqual(out.count('version="1.1"'), 2)
        self.assertNotIn('"1.0"', out)


if __name__ == "__main__":
    unittest.main()
