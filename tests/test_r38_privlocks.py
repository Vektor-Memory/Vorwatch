#!/usr/bin/env python3
"""vorwatch-fixpr: no private name goes to pypi.org; uv dev-dependencies pins; Pipfile.lock's own categories."""
import json
import unittest

from test_r37_locks import Base, pr, sha, tomllib, Uv, Composer

PYPI = {"name": "pypi", "url": "https://pypi.org/simple"}
OWN = {"name": "own", "url": "https://pkg.example.test/simple"}


def pipfile(sources, other, extra=None):
    held = {"hashes": ["sha256:" + sha("1.0.0sdist")], "index": "pypi", "version": "==1.0.0"}
    lock = {"_meta": {"sources": sources}, "default": {"dep": held, "secret": other}, "develop": {}}
    lock.update(extra or {})
    return {"Pipfile.lock": json.dumps(lock, indent=4, sort_keys=True) + "\n", "Pipfile": '[packages]\ndep = "*"\n'}


@unittest.skipUnless(tomllib, "needs Python 3.11")
class Private(Base):
    def test_nothing_is_asked(self):
        asked = []
        pr.public = lambda *a, **k: asked.append(a)
        for sources, more in (([PYPI, OWN], {"index": "own"}), ([PYPI, OWN], {}), ([OWN, PYPI], {}),
                              ([PYPI], {"index": "gone"})):
            other = dict({"version": "==2.0"}, **more)
            self.refused(pr.edit_pipfile, pipfile(sources, other), "Pipfile.lock", "dep", "private index")
            files = pipfile(sources, {"version": "==2.0", "index": "pypi"}, {"docs": {"hidden": other}})
            self.refused(pr.edit_pipfile, files, "Pipfile.lock", "dep", "private index")
        self.assertEqual(asked, [])

    def test_own_categories_are_raised(self):
        self.pypi("dep", "1.0.0")
        self.pypi("dep", "1.0.1")
        self.pypi("secret", "2.0")
        held = {"hashes": ["sha256:" + sha("1.0.0sdist")], "index": "pypi", "version": "==1.0.0"}
        files = pipfile([PYPI], {"version": "==2.0"}, {"docs": {"dep": held}})
        out = self.change(pr.edit_pipfile, files, "Pipfile.lock", "dep", "PyPI")
        self.assertEqual(json.loads(out)["docs"]["dep"]["version"], "==1.0.1")
        files["Pipfile"] += '[docs]\ndep = "==1.0.0"\n'
        self.refused(pr.edit_pipfile, files, "Pipfile.lock", "dep", "does not fit")

    def test_uv_dev_dependencies(self):
        files = Uv.files(self)
        files["pyproject.toml"] += '[tool.uv]\ndev-dependencies = ["dep==1.0.0"]\n'
        self.refused(pr.edit_uv, files, "uv.lock", "dep", "does not fit")

    def test_composer_look_alike_host(self):
        files = Composer.files(self)
        files["composer.lock"] = files["composer.lock"].replace("//packagist.org/", "//packagist.org.example.test/")
        self.refused(pr.edit_composer, files, "composer.lock", "v/dep", "does not come from")


if __name__ == "__main__":
    unittest.main()
