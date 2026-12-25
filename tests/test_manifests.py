"""Manifests with no lock file: what the file writes out is read, everything else is a GAP, no version is made up."""
import contextlib
import importlib.machinery
import importlib.util
import io
import os
import sys
import tempfile
import unittest
import zipfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("vwl_m", os.path.join(BIN, "vorwatch-libscan"))
lib = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwl_m", loader))
loader.exec_module(lib)


class Manifests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        os.mkdir(os.path.join(self.tmp.name, ".git"))

    def put(self, name, text):
        path = os.path.join(self.tmp.name, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path

    def read(self, path):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            found = lib.parse_file(path)
        self.assertNotIn("ERR\t", out.getvalue())
        return {(n, v) for _e, n, v in found}, out.getvalue()

    def test_requirements_ranges_are_gaps(self):
        path = self.put("requirements-docs.txt", "# c\n-r x.txt\nsphinx>=8.2\npyenchant\nPyYAML~=6.0 # why\nwild==1.*\n"
                        "a==1.0 \\\n    --hash=sha256:00\ngit+https://u:secretpw@h/x.git\n")
        found, out = self.read(path)
        self.assertEqual(found, {("a", "1.0")})
        self.assertIn("5 requirements not checked", out)
        self.assertNotIn("secretpw", out)

    def test_setup_py_is_read_not_run(self):
        path = self.put("setup.py", "import sys\nraise SystemExit(9)\nDEV = ['mock==5.1.0']\n"
                        "setup(install_requires=['ducktape==0.17.0', 'requests>=2.32'], extras_require={'d': DEV},"
                        " tests_require=read())\n")
        found, out = self.read(path)
        self.assertEqual(found, {("ducktape", "0.17.0"), ("mock", "5.1.0")})
        self.assertIn("requests >=2.32", out)
        self.assertIn("built by code", out)

    def test_setup_cfg(self):
        path = self.put("setup.cfg", "[options]\ninstall_requires =\n    six==1.16.0\n    attrs>=1\n"
                        "[options.extras_require]\nx = idna==3.7\n")
        self.assertEqual(self.read(path)[0], {("six", "1.16.0"), ("idna", "3.7")})

    def test_package_json_only_without_a_lock(self):
        path = self.put("package.json", '{"devDependencies": {"a": "2.4.15", "b": "^1.6.2", "c": "npm:d@1.0.0"}}')
        found, out = self.read(path)
        self.assertEqual(found, {("a", "2.4.15"), ("d", "1.0.0")})
        self.assertIn("b ^1.6.2", out)
        self.put("yarn.lock", "")
        self.assertEqual(self.read(path), (set(), ""))

    def test_gradle(self):
        self.put("gradle.properties", "swaggerVersion=2.2.55\n")
        path = self.put("gradle/dependencies.gradle", '''// "no.such:comment:9.9"
if (x) { versions["scala"] = other } else { versions["scala"] = "2.13.18" }
versions += [
  jackson: "2.22.4",
  checkstyle: x ? y : "12.3.1",
]
libs += [
  databind: "com.fasterxml.jackson.core:jackson-databind:$versions.jackson",
  swagger: "io.swagger.core.v3:swagger-annotations:$swaggerVersion",
  scala: "org.scala-lang:scala-library:$versions.scala",
  net: "commons-net:commons-net:3.13.0",
]
dependencies {
  implementation group: 'g.h', name: 'art', version: '1.5'
  api 'org.x:from-bom'
  api 'org.x:dynamic:1.+'
  api 'org.x:single:$swaggerVersion'
}
plugins { }
''')
        found, out = self.read(path)
        self.assertEqual(found, {("com.fasterxml.jackson.core:jackson-databind", "2.22.4"), ("g.h:art", "1.5"),
                                 ("io.swagger.core.v3:swagger-annotations", "2.2.55"), ("commons-net:commons-net", "3.13.0")})
        for name in ("org.scala-lang:scala-library", "org.x:from-bom", "org.x:dynamic", "org.x:single"):
            self.assertIn(name, out)

    def test_version_catalog(self):
        path = self.put("gradle/libs.versions.toml", '[versions]\nk = "1.2"\nr = { strictly = "3" }\n[libraries]\n'
                        'a = { module = "g:a", version.ref = "k" }\nb = { group = "g", name = "b", version = "2.0" }\n'
                        'c = "g:c:4.0"\nd = { module = "g:d", version.ref = "r" }\ne = { module = "g:e" }\n')
        found, out = self.read(path)
        self.assertEqual(found, {("g:a", "1.2"), ("g:b", "2.0"), ("g:c", "4.0")})
        self.assertIn("2 catalog libraries", out)

    def test_eggs_and_which_files_are_picked_up(self):
        path = os.path.join(self.tmp.name, "x.egg")
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("EGG-INFO/PKG-INFO", "Metadata-Version: 1.0\r\nName: omelet\r\nVersion: 1.0\r\n\r\nVersion: 9\r\n")
        self.assertEqual(self.read(path)[0], {("omelet", "1.0")})
        self.assertTrue(lib.is_manifest("p/requirements", "base.txt"))
        self.assertTrue(lib.is_manifest("p/site-packages/a.egg-info", "PKG-INFO"))
        self.assertFalse(lib.is_manifest("p/src/a.egg-info", "PKG-INFO"))
        self.assertFalse(lib.is_manifest("p", "notes.txt"))
        for name in ("package.json", "PKG-INFO"):     # the image scan has its own readers for these
            self.assertNotIn(name, lib.PARSERS)


if __name__ == "__main__":
    unittest.main()
