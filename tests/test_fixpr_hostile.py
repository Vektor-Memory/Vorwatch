#!/usr/bin/env python3
"""Hostile and unusual files against the setup.cfg, Gradle and packages.config editors of vorwatch-fixpr."""
import importlib.machinery
import importlib.util
import os
import time
import unittest

_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-fixpr")
_loader = importlib.machinery.SourceFileLoader("vw_fixpr_hostile", _path)
P = importlib.util.module_from_spec(importlib.util.spec_from_loader("vw_fixpr_hostile", _loader))
_loader.exec_module(P)


def run(edit, files, path, name):
    def read(p):
        return files.get(p)
    read.listing = lambda f: [p for p in files if os.path.dirname(p) == f]
    return edit(read, path, name, "1.0", "1.1", None)[path]


def gradle(text, **more):
    return run(P.edit_gradle, dict({"build.gradle": text}, **more), "build.gradle", "g:a")


CONFIG = '<packages><package id="N" version="1.0" /></packages>'
HINT = "<HintPath>..\\packages\\N.1.0\\lib\\N.dll</HintPath>"


def config(files, text=CONFIG):
    return run(P.edit_packages_config, dict({"s/p/packages.config": text}, **files), "s/p/packages.config", "N")


class Gradle(unittest.TestCase):
    def test_text_is_not_a_dependency(self):
        for text in ('def d = """\n  use "g:a:1.0"\n"""\n', "def d = '''\n  \"g:a:1.0\"\n'''\n", 'println "g:a:1.0"\n',
                     '  logger.lifecycle("g:a:1.0")\n'):
            with self.assertRaises(P.Refuse):
                gradle(text)
        self.assertIn('implementation "g:a:1.1"', gradle('println "hi"\nimplementation "g:a:1.0"\n'))

    def test_other_lock_files(self):
        for lock in ("buildscript-gradle.lockfile", "settings-gradle.lockfile"):
            with self.assertRaises(P.Refuse):
                gradle('classpath "g:a:1.0"\n', **{lock: ""})


class PackagesConfig(unittest.TestCase):
    def test_hint_path_anywhere_above(self):
        for file in ("s/p/a.vcxproj", "s/p/A.CSPROJ", "s/a.csproj", "s/p/Directory.Build.targets", "Directory.Build.props"):
            with self.assertRaises(P.Refuse, msg=file):
                config({file: HINT})
        self.assertIn('version="1.1"', config({"s/a.csproj": "<Project />"}))


class SetupCfg(unittest.TestCase):
    def test_header_with_a_comment_ends_the_section(self):
        out = run(P.edit_setupcfg, {"setup.cfg": "[options]\ninstall_requires =\n  n==1.0\n[metadata] # x\ninstall_requires = n==1.0\n"},
                  "setup.cfg", "n")
        self.assertEqual(out.count("n==1.1"), 1)


class NoHang(unittest.TestCase):
    def test_long_hostile_input(self):
        start = time.time()
        with self.assertRaises(P.Refuse):
            run(P.edit_setupcfg, {"setup.cfg": "[options]\na" + " " * 200000 + "\n"}, "setup.cfg", "n")
        config({}, CONFIG + "<!--" * 100000)
        config({}, CONFIG + "<![CDATA[" * 50000)
        self.assertLess(time.time() - start, 10)


if __name__ == "__main__":
    unittest.main()
