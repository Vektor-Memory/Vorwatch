#!/usr/bin/env python3
"""vorwatch-fixpr: composer.lock, Cargo.lock, uv.lock and Pipfile.lock. The registries are answers written here; no network."""
import hashlib
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_fixpr import pr

try:
    import tomllib
except ImportError:
    tomllib = None


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


class Base(unittest.TestCase):
    def setUp(self):
        self.answers, self.real = {}, pr.public
        pr.public = lambda kind, path, name, raw=False: self.answers[kind, name if kind != "pypi" else path]

    def tearDown(self):
        pr.public = self.real

    def change(self, edit, files, lock, name, eco, old="1.0.0", new="1.0.1"):
        out = edit(files.get, lock, name, old, new, None)[lock]
        self.assertTrue(pr.proven(lock, files[lock], out, eco, name, old, new), out)
        self.assertTrue(pr.only_this(lock, files[lock], out, name, old, new), out)
        return out

    def refused(self, edit, files, lock, name, why, new="1.0.1"):
        with self.assertRaisesRegex(pr.Refuse, why):
            edit(files.get, lock, name, "1.0.0", new, None)

    def pypi(self, name, version, needs=()):
        self.answers["pypi", "/pypi/%s/%s/json" % (name, version)] = {
            "info": {"name": name, "version": version, "requires_dist": list(needs), "requires_python": ">=3.8"},
            "urls": [{"filename": "%s-%s%s" % (name, version, end), "packagetype": kind, "size": 5,
                      "url": "https://files.pythonhosted.org/p/%s-%s%s" % (name, version, end),
                      "upload_time_iso_8601": "2024-01-02T03:04:05.678901Z", "digests": {"sha256": sha(version + kind)}}
                     for end, kind in ((".tar.gz", "sdist"), ("-py3-none-any.whl", "bdist_wheel"))]}


@unittest.skipUnless(tomllib, "needs Python 3.11")
class Cargo(Base):
    LOCK = ('version = 4\n\n[[package]]\nname = "a"\nversion = "0.1.0"\ndependencies = [\n "dep",\n]\n\n[[package]]\nname = "dep"\n'
            'version = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "%s"\n' % sha("1.0.0"))
    TOML = '[package]\nname = "a"\nversion = "0.1.0"\n[dependencies]\ndep = "1"\n'

    def index(self, deps=(), **more):
        self.answers["crates", "dep"] = "\n".join(json.dumps(dict(
            {"name": "dep", "vers": v, "cksum": sha(v), "deps": [], "features": {}}, **(more if v == "1.0.1" else {})))
            for v in ("1.0.0", "1.0.1")).encode()

    def test_changed_and_refused(self):
        files = {"Cargo.lock": self.LOCK, "Cargo.toml": self.TOML}
        self.index()
        out = self.change(pr.edit_cargo, files, "Cargo.lock", "dep", "crates.io")
        self.assertEqual(out, self.LOCK.replace('"1.0.0"', '"1.0.1"').replace(sha("1.0.0"), sha("1.0.1")))
        for toml, why in ((self.TOML.replace('"1"', '"=1.0.0"'), "does not fit"), (self.TOML + "[workspace]\n", "workspace"),
                          (self.TOML.replace('"1"', '{ git = "x" }'), "source of its own")):
            self.refused(pr.edit_cargo, dict(files, **{"Cargo.toml": toml}), "Cargo.lock", "dep", why)
        self.refused(pr.edit_cargo, {"Cargo.lock": self.LOCK}, "Cargo.lock", "dep", "its own package manager")
        for more, why in (({"features": {"x": []}}, "other crates"), ({"yanked": True}, "withdrawn")):
            self.index(**more)
            self.refused(pr.edit_cargo, files, "Cargo.lock", "dep", why)


@unittest.skipUnless(tomllib, "needs Python 3.11")
class Uv(Base):
    def files(self, spec=">=1"):
        row = lambda v, kind, end: ('{ url = "https://files.pythonhosted.org/p/dep-%s%s", hash = "sha256:%s", size = 5, '
                                    'upload-time = "2024-01-02T03:04:05.678Z" }' % (v, end, sha(v + kind)))
        lock = ('version = 1\nrequires-python = ">=3.9"\n\n[[package]]\nname = "a"\nversion = "0.1.0"\nsource = { virtual = "." }\n'
                'dependencies = [\n    { name = "dep" },\n]\n\n[[package]]\nname = "dep"\nversion = "1.0.0"\n'
                'source = { registry = "https://pypi.org/simple" }\nsdist = %s\nwheels = [\n    %s,\n]\n'
                % (row("1.0.0", "sdist", ".tar.gz"), row("1.0.0", "bdist_wheel", "-py3-none-any.whl")))
        return {"uv.lock": lock, "pyproject.toml": '[project]\nname = "a"\ndependencies = ["dep%s"]\n' % spec}

    def test_changed_and_refused(self):
        self.pypi("dep", "1.0.0")
        self.pypi("dep", "1.0.1")
        files = self.files()
        out = self.change(pr.edit_uv, files, "uv.lock", "dep", "PyPI")
        self.assertEqual(out, files["uv.lock"].replace("1.0.0", "1.0.1").replace(sha("1.0.0sdist"), sha("1.0.1sdist"))
                         .replace(sha("1.0.0bdist_wheel"), sha("1.0.1bdist_wheel")))
        self.refused(pr.edit_uv, self.files("==1.0.0"), "uv.lock", "dep", "does not fit")
        self.pypi("dep", "1.0.1", ["other"])
        self.refused(pr.edit_uv, files, "uv.lock", "dep", "needs other")


@unittest.skipUnless(tomllib, "needs Python 3.11")
class Pipfile(Base):
    def files(self, spec='"*"'):
        lock = {"_meta": {"sources": [{"name": "pypi", "url": "https://pypi.org/simple"}]},
                "default": {"dep": {"hashes": ["sha256:" + sha("1.0.0sdist")], "index": "pypi", "version": "==1.0.0"},
                            "user": {"hashes": [], "version": "==2.0"}}, "develop": {}}
        return {"Pipfile.lock": json.dumps(lock, indent=4, sort_keys=True) + "\n", "Pipfile": "[packages]\ndep = %s\n" % spec}

    def test_changed_and_refused(self):
        self.pypi("dep", "1.0.0")
        self.pypi("dep", "1.0.1")
        self.pypi("user", "2.0", ["dep>=1.0"])
        out = self.change(pr.edit_pipfile, self.files(), "Pipfile.lock", "dep", "PyPI")
        self.assertIn(sha("1.0.1bdist_wheel"), out)
        self.refused(pr.edit_pipfile, self.files('"==1.0.0"'), "Pipfile.lock", "dep", "does not fit")
        self.pypi("user", "2.0", ["dep<1.0.1"])
        self.refused(pr.edit_pipfile, self.files(), "Pipfile.lock", "dep", "does not fit")


class Composer(Base):
    def files(self, spec="^1.0", other=None):
        entry = {"name": "v/dep", "version": "1.0.0", "dist": {"url": "https://x/a", "reference": "a" * 40},
                 "require": {"php": ">=8"}, "notification-url": "https://packagist.org/downloads/"}
        lock = {"content-hash": "h", "packages": [entry] + ([other] if other else []), "packages-dev": []}
        return {"composer.lock": json.dumps(lock, indent=4) + "\n", "composer.json": json.dumps({"require": {"v/dep": spec}})}

    def registry(self, **more):
        dist = lambda c: {"url": "https://x/" + c, "reference": c * 40}
        self.answers["packagist", "v/dep"] = {"minified": "composer/2.0", "packages": {"v/dep": [
            dict({"name": "v/dep", "version": "v1.0.1", "dist": dist("b"), "source": dist("b"), "require": {"php": ">=8"}}, **more),
            {"version": "v1.0.0", "dist": dist("a"), "source": dist("a"), "require": {"php": ">=8"}}]}}

    def test_changed_and_refused(self):
        self.registry()
        out = self.change(pr.edit_composer, self.files(), "composer.lock", "v/dep", "Packagist")
        self.assertIn("b" * 40, out)
        self.assertIn('"content-hash": "h"', out)
        for spec, other in (("1.0.0", None), ("^1.0", {"name": "v/o", "version": "1", "require": {"v/dep": "<1.0.1"}}),
                            ("^1.0", {"name": "v/o", "version": "1", "conflict": {"v/dep": ">=1.0.1"}})):
            self.refused(pr.edit_composer, self.files(spec, other), "composer.lock", "v/dep", "does not fit|conflicts")
        self.registry(require={"php": ">=8.2"})
        self.refused(pr.edit_composer, self.files(), "composer.lock", "v/dep", "needs other")


if __name__ == "__main__":
    unittest.main()
