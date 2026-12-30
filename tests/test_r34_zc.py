#!/usr/bin/env python3
"""zc: affected functions guessed from the advisory text (reach) and more file kinds for fix-pr. Invented packages,
no network."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_fixpr as base          # noqa: E402  (loads bin/vorwatch-fixpr with no network)
from test_fixpr import pr          # noqa: E402

loader = importlib.machinery.SourceFileLoader("vw_reach_zc", os.path.join(HERE, "..", "bin", "vorwatch-reach"))
reach = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(reach)


def label(eco, sources, advisory, manifest=None):
    manifest = manifest or {"PyPI": "requirements.txt", "npm": "package-lock.json", "crates.io": "Cargo.lock",
                            "RubyGems": "Gemfile.lock", "Maven": "pom.xml"}[eco]
    name = {"Maven": "com.thoughtworks.xstream:xstream"}.get(eco, "zorblib")
    with tempfile.TemporaryDirectory() as root:
        path = os.path.join(root, manifest)
        for p, text in [(path, "{}" if eco == "npm" else "")] + [(os.path.join(root, k), v) for k, v in sources.items()]:
            with open(p, "w") as f:
                f.write(text)
        return reach.label([(eco, name, "1", "X", path)], {"X": advisory}, {})[0][4:]


def adv(details, **more):
    return dict({"summary": "", "details": details, "affected": [{"package": {"name": "zorblib"}}]}, **more)


class Guess(unittest.TestCase):
    def test_names_written_as_code(self):
        g = reach.guessed_functions(adv("ReDoS in `zorblib.parse()` and Foo.bar() and `Template#render`; see "
                                        "https://e.invalid/x.y() and zorblib.core.escape_html. Fixed in v2.3.1, setup.py."), "zorblib")
        self.assertEqual(g, ["zorblib.parse", "Template#render", "Foo.bar", "zorblib.core.escape_html"])

    def test_prose_words_are_not_names(self):
        for text in ("Upgrade to 1.2.3 (e.g. `pip install -U zorblib`).", "See README.md and node.js docs.",
                     "A crafted `JSON` file.", "Calling `zorblib()` crashes.", "Use `x()` or `__init__`."):
            self.assertEqual(reach.guessed_functions(adv(text), "zorblib"), [], text)

    def test_large_text_is_cut(self):
        self.assertLessEqual(len(reach.guessed_functions(adv("`fn%d()` " * 100000 % tuple(range(100000))), "zorblib")),
                             reach.GUESS_MAX)


class Reach(unittest.TestCase):
    A = adv("Arbitrary code runs when `zorblib.loads()` is given untrusted data.")

    def test_python_guess_seen(self):
        got = label("PyPI", {"a.py": "import zorblib\nzorblib.loads(x)\n"}, self.A)
        self.assertEqual(got[0], "imported")
        self.assertIn("affected function seen: zorblib.loads", got[1])
        self.assertIn("guessed from the advisory text", got[1])

    def test_python_guess_not_seen_stays_unknown(self):
        got = label("PyPI", {"a.py": "import zorblib\nzorblib.dumps(x)\n"}, self.A)
        self.assertEqual(got[0], "imported")
        self.assertTrue(got[1].startswith("affected functions unknown: none listed"), got)
        self.assertNotIn("not seen:", got[1])

    def test_js_guess(self):
        got = label("npm", {"a.js": "const z = require('zorblib')\nz.loads(1)\n"}, self.A)
        self.assertIn("seen: zorblib.loads", got[1])
        got = label("npm", {"a.js": "const z = require('zorblib')\nz.other(1)\n"}, self.A)
        self.assertTrue(got[1].startswith("affected functions unknown"), got)

    def test_listed_functions_win_over_text(self):
        a = adv("`zorblib.loads()` is bad")
        a["affected"][0]["ecosystem_specific"] = {"affected_functions": ["zorblib.other"]}
        got = label("PyPI", {"a.py": "import zorblib\nzorblib.loads(x)\n"}, a)
        self.assertTrue(got[1].startswith("affected functions not seen: zorblib.other"), got)

    def test_rust_guess_by_name_only_positive(self):
        a = adv("Out of bounds read in `Decoder::decode_frame`.")
        got = label("crates.io", {"a.rs": "use zorblib::Decoder;\nfn f(d: Decoder) { d.decode_frame(); }\n"}, a)
        self.assertIn("seen: Decoder::decode_frame (by name)", got[1])
        self.assertIn("guessed", got[1])
        got = label("crates.io", {"a.rs": "use zorblib::Decoder;\nfn f() {}\n"}, a)
        self.assertTrue(got[1].startswith("affected functions unknown: none listed"), got)

    def test_ruby_and_java_add_detail_only(self):
        a = adv("XSS in `Zorblib::Sanitizer.clean`.")
        got = label("RubyGems", {"a.rb": "require 'zorblib'\nZorblib::Sanitizer.clean(x)\n"}, a)
        self.assertEqual(got[0], "imported")
        self.assertIn("guessed", got[1])
        got = label("RubyGems", {"a.rb": "require 'zorblib'\nputs 1\n"}, a)
        self.assertEqual(got, ("imported", ""))
        j = {"details": "Remote code via `XStream.fromXML()`.",
             "affected": [{"package": {"name": "com.thoughtworks.xstream:xstream"}}]}
        got = label("Maven", {"A.java": "import com.thoughtworks.xstream.XStream;\nclass A { Object f(XStream x, String s) { return x.fromXML(s); } }\n"}, j)
        self.assertIn("seen: XStream.fromXML (by name)", got[1])

    def test_guess_never_turns_into_not_seen_after_call_graph(self):
        class Graphs:
            calls = []

            def answer(self, eco, folder, name, version, advisory, symbols):
                self.calls.append(list(symbols))
                return ("none", "no call path found") if symbols else ("unknown", "the advisory names no function")
        g = Graphs()
        got = reach.follow(g, "PyPI", "zorblib", "1", "/nowhere", self.A, ("imported", "affected functions unknown: none listed"))
        self.assertEqual(got[0], "imported")
        self.assertNotIn("no call path found", got[1])
        self.assertEqual(g.calls, [[], ["zorblib.loads"]])

        class Called(Graphs):
            def answer(self, *a):
                return ("called", "call path: a > zorblib.loads") if a[-1] else ("unknown", "x")
        got = reach.follow(Called(), "PyPI", "zorblib", "1", "/nowhere", self.A, ("imported", ""))
        self.assertEqual(got[0], "called")
        self.assertIn("guessed from the advisory text", got[1])


def run(edit, files, path, name, eco, old="1.0.0", new="1.0.1"):
    out = edit(files.get, path, name, old, new, None)
    assert pr.proven(path, files[path], out[path], eco, name, old, new), out[path]
    return out[path]


class SetupCfg(unittest.TestCase):
    def edit(self, text, **more):
        return run(pr.edit_setupcfg, {"setup.cfg": text, **more}, "setup.cfg", "Django", "PyPI")

    def refused(self, text, why, more=None):
        with self.assertRaisesRegex(pr.Refuse, why):
            pr.edit_setupcfg({"setup.cfg": text, **(more or {})}.get, "setup.cfg", "django", "1.0.0", "1.0.1", None)

    def test_edit(self):
        text = ("[metadata]\nname = a\nversion = 1.0.0\n[options]\ninstall_requires =\n    flask==1.0.0\n"
                "    django[argon2] == 1.0.0 ; python_version > '3'  # django==1.0.0\n"
                "tests_require = Django==1.0.0\n[options.extras_require]\nx =\n  django==1.0.0\n")
        want = text.replace("== 1.0.0 ;", "== 1.0.1 ;").replace("Django==1.0.0", "Django==1.0.1") \
            .replace("  django==1.0.0\n", "  django==1.0.1\n")
        self.assertEqual(self.edit(text), want)
        crlf = "[options]\r\ninstall_requires =\r\n    django==1.0.0\r\n"
        self.assertEqual(self.edit(crlf), crlf.replace("1.0.0", "1.0.1"))

    def test_refused(self):
        self.refused("[options]\ninstall_requires =\n    django>=1.0.0\n", "exactly")
        self.refused("[metadata]\nrequires = django==1.0.0\n", "exactly")
        self.refused("[options]\ninstall_requires =\n    django==1.0.0.post1\n", "exactly")
        self.refused("[options]\ninstall_requires = django==1.0.0; flask==2.0\n", "more than one")
        self.refused("[options]\ninstall_requires =\n    django==1.0.0 %(x)s\n", "exactly|more than one")
        for lock in ("poetry.lock", "Pipfile.lock", "uv.lock"):
            self.refused("[options]\ninstall_requires =\n    django==1.0.0\n", "made again", {lock: "x"})

    def test_corrupt(self):
        for text in ("[options\ninstall_requires =\n django==1.0.0\n", "\x00\x01", "", "=\n==\n[[["):
            try:
                out = pr.edit_setupcfg({"setup.cfg": text}.get, "setup.cfg", "django", "1.0.0", "1.0.1", None)
            except (pr.Refuse, ValueError):
                continue
            # whatever was changed must be proven by reading the file again; build() refuses it otherwise
            self.assertFalse(pr.proven("setup.cfg", text, out["setup.cfg"], "PyPI", "django", "1.0.0", "1.0.1") and "[options\n" in text)


class GradleScript(unittest.TestCase):
    NAME = "com.example:lib"

    def edit(self, text, path="build.gradle", **more):
        return run(pr.edit_gradle, {path: text, **more}, path, self.NAME, "Maven")

    def refused(self, text, why, more=None, path="build.gradle"):
        with self.assertRaisesRegex(pr.Refuse, why):
            pr.edit_gradle({path: text, **(more or {})}.get, path, self.NAME, "1.0.0", "1.0.1", None)

    def test_edit(self):
        text = ("dependencies {\n    implementation 'com.example:lib:1.0.0'  // com.example:lib:1.0.0\n"
                "    /* 'com.example:lib:1.0.0' */\n    testImplementation group: 'com.example', name: 'lib', version: '1.0.0'\n"
                "    implementation 'com.example:other:1.0.0'\n}\n")
        want = text.replace("implementation 'com.example:lib:1.0.0'", "implementation 'com.example:lib:1.0.1'") \
            .replace("version: '1.0.0'", "version: '1.0.1'")
        self.assertEqual(self.edit(text), want)
        kts = 'dependencies {\n    implementation("com.example:lib:1.0.0:sources@jar")\n}\n'
        self.assertEqual(self.edit(kts, "app/build.gradle.kts"), kts.replace("1.0.0", "1.0.1"))

    def test_refused(self):
        self.refused("implementation 'com.example:lib:$v'\n", "not written out")
        self.refused("implementation 'com.example:lib:1.0.0'\n", "again", {"gradle.lockfile": "x"})
        self.refused("implementation 'com.example:lib:1.0.0'\n", "again", {"gradle/verification-metadata.xml": "x"})
        self.refused("implementation 'com.example:lib:1.0.0'\n", "under a name", {"gradle.properties": "libVersion=1.0.0\n"})
        # a variable holding the same old version stays: reading again shows the old version, so build() refuses it
        text = "def v = '1.0.0'\nimplementation 'com.example:lib:1.0.0'\nimplementation \"com.example:lib:$v\"\n"
        out = pr.edit_gradle({"build.gradle": text}.get, "build.gradle", self.NAME, "1.0.0", "1.0.1", None)["build.gradle"]
        self.assertFalse(pr.proven("build.gradle", text, out, "Maven", self.NAME, "1.0.0", "1.0.1"))

    def test_corrupt(self):
        for text in ("/* never closed 'com.example:lib:1.0.0'", "'com.example:lib:1.0.0", "\x00"):
            try:
                out = pr.edit_gradle({"build.gradle": text}.get, "build.gradle", self.NAME, "1.0.0", "1.0.1", None)
            except pr.Refuse:
                continue
            self.fail("changed %r into %r" % (text, out))


class PackagesConfig(unittest.TestCase):
    TEXT = ('<?xml version="1.0" encoding="utf-8"?>\n<packages>\n  <!-- <package id="Zorb.Lib" version="1.0.0" /> -->\n'
            '  <package id="Zorb.Lib" version="1.0.0" targetFramework="net48" />\n'
            '  <package id="Other" version="1.0.0" targetFramework="net48" />\n</packages>\n')

    def files(self, **more):
        files = {"src/packages.config": self.TEXT, **more}
        get = files.get

        def read(path):
            return get(path)
        read.listing = lambda folder: sorted(p for p in files if p.rsplit("/", 1)[0] == folder)
        return files, read

    def test_edit(self):
        files, read = self.files(**{"src/App.csproj": '<Project Sdk="Microsoft.NET.Sdk"></Project>'})
        out = pr.edit_packages_config(read, "src/packages.config", "zorb.lib", "1.0.0", "1.0.1", None)["src/packages.config"]
        self.assertEqual(out, self.TEXT.replace('Lib" version="1.0.0" target', 'Lib" version="1.0.1" target'))
        self.assertTrue(pr.proven("src/packages.config", self.TEXT, out, "NuGet", "Zorb.Lib", "1.0.0", "1.0.1"))

    def test_refused(self):
        files, read = self.files(**{"src/App.csproj": r'<HintPath>..\packages\Zorb.Lib.1.0.0\lib\net48\Zorb.Lib.dll</HintPath>'})
        with self.assertRaisesRegex(pr.Refuse, "folder of the old version"):
            pr.edit_packages_config(read, "src/packages.config", "Zorb.Lib", "1.0.0", "1.0.1", None)
        with self.assertRaisesRegex(pr.Refuse, "could not be listed"):
            pr.edit_packages_config({"src/packages.config": self.TEXT}.get, "src/packages.config", "Zorb.Lib", "1.0.0", "1.0.1", None)
        files, read = self.files(**{"src/packages.lock.json": "{}"})
        with self.assertRaisesRegex(pr.Refuse, "made again"):
            pr.edit_packages_config(read, "src/packages.config", "Zorb.Lib", "1.0.0", "1.0.1", None)

    def test_corrupt(self):
        for text in ("<packages><package id='Zorb.Lib' version='1.0.0'", "\x00", "<packages/>"):
            files = {"packages.config": text}
            read = files.get
            try:
                out = pr.edit_packages_config(type("R", (), {"__call__": lambda s, p: files.get(p),
                                                             "listing": lambda s, f: []})(), "packages.config",
                                              "Zorb.Lib", "1.0.0", "1.0.1", None)["packages.config"]
            except pr.Refuse:
                continue
            self.assertFalse(pr.proven("packages.config", text, out, "NuGet", "Zorb.Lib", "1.0.0", "1.0.1"), text)


class Through(unittest.TestCase):
    """the whole build(), from a folder on this machine; a link is refused"""

    def test_build_folder(self):
        with tempfile.TemporaryDirectory() as top:
            os.makedirs(os.path.join(top, "src"))
            with open(os.path.join(top, "src", "packages.config"), "w") as f:
                f.write(PackagesConfig.TEXT)
            with open(os.path.join(top, "setup.cfg"), "w") as f:
                f.write("[options]\ninstall_requires =\n    django==1.0.0\n")
            os.symlink(os.path.join(top, "setup.cfg"), os.path.join(top, "build.gradle"))
            plans = {os.path.join(top, "src", "packages.config"): [("NuGet", "Zorb.Lib", "1.0.0", ["X-1"], ("1.0.1", [], None))],
                     os.path.join(top, "setup.cfg"): [("PyPI", "django", "1.0.0", ["X-2"], ("1.0.1", [], None))],
                     os.path.join(top, "build.gradle"): [("Maven", "com.example:lib", "1.0.0", ["X-3"], ("1.0.1", [], None))]}
            files, done, left = pr.build(plans, top, pr.Folder(top), [], False, None)
            self.assertEqual(sorted(files), ["setup.cfg", "src/packages.config"])
            self.assertEqual([d["path"] for d in done], ["setup.cfg", "src/packages.config"])
            self.assertEqual([(l[1], l[2]) for l in left], [("build.gradle", "the file is a link")])


if __name__ == "__main__":
    unittest.main()
