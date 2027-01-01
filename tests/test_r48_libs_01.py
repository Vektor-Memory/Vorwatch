"""A manifest whose dependencies no lock file fixes is said to be not checked, never read as clean."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
_l = importlib.machinery.SourceFileLoader("vwls48", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-libscan"))
m = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwls48", _l))
_l.exec_module(m)

FILES = {"Cargo.toml": '[package]\nname = "a"\n[dependencies]\nfoo = "1"\n',
         "composer.json": '{"require": {"a/b": "^1"}}',
         "Gemfile": 'gem "rails", "~> 7"\n',
         "Pipfile": '[packages]\nfoo = "*"\n',
         "pubspec.yaml": "name: a\ndependencies:\n  http: ^1.0.0\n",
         "mix.exs": 'defp deps, do: [{:plug, "~> 1.0"}]\n',
         "deno.lock": "{}\n", "Cartfile.resolved": 'github "a/b" "1.0"\n',
         "paket.lock": "NUGET\n", "rebar.lock": "[].\n"}
LOCKS = {"Cargo.toml": "Cargo.lock", "composer.json": "composer.lock", "Gemfile": "Gemfile.lock", "Pipfile": "Pipfile.lock",
         "pubspec.yaml": "pubspec.lock", "mix.exs": "mix.lock"}


def notes(files):
    with tempfile.TemporaryDirectory() as d:
        os.mkdir(os.path.join(d, ".git"))
        for name, text in files.items():
            with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                f.write(text)
        m.ROOTS = [d]
        said = []
        m.walk_lockfiles(said)
        return [n for n in said if "not checked" in n]


class Unlocked(unittest.TestCase):
    def test_said(self):
        for name, text in FILES.items():
            self.assertTrue(notes({name: text}), name)

    def test_quiet_with_a_lock_or_no_dependency(self):
        for name, lock in LOCKS.items():
            self.assertEqual(notes({name: FILES[name], lock: "x\n"}), [], name)
        self.assertEqual(notes({"composer.json": '{"require": {"php": ">=8"}}', "Gemfile": "gemspec\n",
                                "Cargo.toml": '[package]\nname = "a"\n'}), [])


if __name__ == "__main__":
    unittest.main()
