#!/usr/bin/env python3
"""round 32, part d: every lock file fix-pr edits is read again as a whole; go.sum drops the old source row; pnpm checks the
range in any key order; NVD is left alone after two network failures and damaged cache entries are asked again. No network."""
import contextlib
import io
import json
import os
import sys
import tempfile
import time
import unittest
import urllib.error

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_fixpr_more as more
import test_r31_xd as xd
from test_fixpr_more import pr

s, m = xd.s, xd.m


class WholeFile(unittest.TestCase):
    def caught(self, file, before, good, bads, name="lib"):
        self.assertTrue(pr.only_this(file, before, good, name, "1.0.0", "1.0.1"), good)
        for bad in bads:
            self.assertNotEqual(bad, good)
            self.assertFalse(pr.only_this(file, before, bad, name, "1.0.0", "1.0.1"), bad)

    def test_package_lock(self):
        def lock(v, **extra):
            d = {"lockfileVersion": 2, "packages": {"": {"dependencies": {"lib": "^" + v, "dep": "^1.0.0"}},
                                                    "node_modules/lib": {"version": v, "integrity": v},
                                                    "node_modules/dep": {"version": "1.0.0"}},
                 "dependencies": {"lib": {"version": v}, "dep": {"version": "1.0.0"}}}
            d.update(extra)
            return d
        good = lock("1.0.1")
        bads = []
        for spoil in (lambda d: d["packages"].pop("node_modules/dep"), lambda d: d["dependencies"].pop("dep"),
                      lambda d: d["packages"][""]["dependencies"].update(dep="^2.0.0"), lambda d: d.update(name="x"),
                      lambda d: d["packages"]["node_modules/lib"].update(link=True)):
            bad = lock("1.0.1")
            spoil(bad)
            bads.append(json.dumps(bad))
        self.caught("a/package-lock.json", json.dumps(lock("1.0.0")), json.dumps(good), bads)

    def test_yarn(self):
        good = more.YARN.split("lib@")[0] + "lib@" + more.YARN.split("lib@", 1)[1].replace("1.0.0.tgz", "1.0.1.tgz") \
            .replace('version "1.0.0"', 'version "1.0.1"')
        self.caught("yarn.lock", more.YARN, good,
                    [good.split("lib@")[0], good.replace('  version "1.0.0"', '  version "9.0.0"'), good.replace('    dep "^1.0.0"\n', ""),
                     good + "junk\n"])

    def test_pnpm(self):
        good = (more.PNPM.replace("lib@1.0.0", "lib@1.0.1").replace("      lib: 1.0.0", "      lib: 1.0.1")
                .replace("^1.0.0\n        version: 1.0.0", "^1.0.0\n        version: 1.0.1").replace("    deprecated: old\n", ""))
        self.caught("pnpm-lock.yaml", more.PNPM, good,
                    [good.replace("      lib: 1.0.1", "      lib: 1.0.0"), good.replace("  top@2.0.0: {", "  top@2.0.1: {").split("snapshots:")[0],
                     good.replace("specifier: 2.0.0", "specifier: 3.0.0"), good + "  ? odd\n"])

    def test_pnpm_shapes_it_must_read(self):
        text = ("lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n\nimporters:\n\n  .: {}\n\npackages:\n\n  '@s/a@1.0.0':\n"
                "    resolution: {integrity: sha512-x==}\n    engines: {node: '>= 0.4'}\n    cpu: [x64, arm64]\n    hasBin: true\n"
                "    deprecated: >-\n      two\n\n      lines: here\n    transitivePeerDependencies:\n      - supports-color\n")
        got = pr._yaml(text.replace("\n", "\r\n"))["packages"]["@s/a@1.0.0"]
        self.assertEqual((got["engines"], got["cpu"], got["transitivePeerDependencies"]),
                         ({"node": ">= 0.4"}, ["x64", "arm64"], ["supports-color"]))

    def test_pnpm_version_before_specifier(self):
        text = more.PNPM.replace("specifier: ^1.0.0\n        version: 1.0.0", "version: 1.0.0\n        specifier: 1.0.0")
        with self.assertRaisesRegex(pr.Refuse, "does not fit"):
            pr.edit_pnpm({"pnpm-lock.yaml": text}.get, "pnpm-lock.yaml", "lib", "1.0.0", "1.0.1", lambda n, v: more.npm(n, v))

    def test_go_sum(self):
        before = "a v1.0.0 h1:x\na v1.0.0/go.mod h1:y\nb v1.0.0 h1:z\n"
        good = "a v1.0.0/go.mod h1:y\na v1.0.1 h1:n\na v1.0.1/go.mod h1:m\nb v1.0.0 h1:z\n"
        self.caught("go.sum", before, good, [good.replace("b v1.0.0 h1:z\n", ""), good + "c v1.0.0 h1:q\n",
                                            good.replace("h1:z", "h1:w"), good + "odd\n"], name="a")

    def test_gemfile(self):
        good = more.GEMS.replace("lib (1.0.0)", "lib (1.0.1)").replace("b" * 64, more.HEX)
        self.caught("Gemfile.lock", more.GEMS, good,
                    [good.replace("      dep (~> 1.0)\n", ""), good.replace("    top (2.0.0)\n", ""), good.replace("  ruby\n", ""),
                     good.replace("  top\n", "  top (= 2)\n")])

    @unittest.skipIf(sys.version_info < (3, 11), "needs tomllib")
    def test_poetry(self):
        good = more.POETRY.replace('version = "1.0.0"', 'version = "1.0.1"').replace("lib-1.0.0", "lib-1.0.1")
        self.caught("poetry.lock", more.POETRY, good,
                    [good.replace('[package.dependencies]\ndep = ">=1"\n', ""), good.replace('"2.0.0"', '"2.0.1"'),
                     good.replace(more.HEX, "c" * 64), good + "[[["])

    def test_the_plan_refuses_an_edit_that_loses_a_package(self):
        lock = json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/lib": {"version": "1.0.0"},
                                                              "node_modules/dep": {"version": "1.0.0"}}})
        broken = json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/lib": {"version": "1.0.1"}}})
        was = pr.editor, pr.proven
        self.addCleanup(lambda: (setattr(pr, "editor", was[0]), setattr(pr, "proven", was[1])))
        pr.editor = lambda eco, path: lambda *a: {path: broken}
        pr.proven = lambda *a: True
        top = tempfile.mkdtemp()

        class Source:
            def read(self, path):
                return lock.encode()

        plans = {os.path.join(top, "package-lock.json"): [("npm", "lib", "1.0.0", ["X"], ("1.0.1", [], None))]}
        files, done, left = pr.build(plans, top, Source(), None, False, None)
        self.assertEqual((files, done), ({}, []))
        self.assertIn("more changed", left[0][2])


class GoSumRows(more.Base):
    def test_old_source_row_goes_and_its_go_mod_row_stays(self):
        files = {"go.mod": more.GOMOD, "go.sum": more.GOSUM}
        got = self.change(pr.edit_gomod, files, "go.mod", "example.com/Lib", "Go")["go.sum"]
        self.assertNotIn("example.com/Lib v1.0.0 h1:", got)
        self.assertIn("example.com/Lib v1.0.0/go.mod h1:", got)
        self.assertTrue(pr.only_this("go.sum", more.GOSUM, got, "example.com/Lib", "1.0.0", "1.0.1"))


class Nvd(unittest.TestCase):
    PODS = "PODS:\n" + "".join("  - P%d (2.0.0)\n" % i for i in range(5)) + "\nSPEC REPOS:\n  trunk:\n" + "".join("    - P%d\n" % i for i in range(5))

    def setUp(self):
        self.was = s._cloud, s.post, s.CACHE, s.NVD_PAUSE
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.saved = os.path.join(tmp.name, "vorwatch-nvd-pods.json")
        self.asked = []
        test = self

        class Cloud:
            def allowed(self, name):
                return True, ""

            def call(self, name, url, what, **kw):
                if name != "nvd-pods":
                    p = next(x for x in ("P0", "P1", "P2", "P3", "P4") if "/%s/" % x in url or "/%s." % x in url)
                    return xd.spec(git="https://github.com/o/%s.git" % p, tag="2.0.0")
                test.asked.append(url.rsplit(":", 1)[1])
                answer = test.answers.pop(0) if test.answers else None
                if answer is None:
                    raise urllib.error.URLError("timed out")
                return answer

        s._cloud, s.post, s.CACHE, s.NVD_PAUSE = Cloud, xd.post, os.path.join(tmp.name, "cache.json"), 0
        self.answers = []

    def tearDown(self):
        s._cloud, s.post, s.CACHE, s.NVD_PAUSE = self.was

    def scan(self):
        pk = m.podfile_lock("Podfile.lock", lambda p: self.PODS, None)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            s.pod_scan([(n, v, "Podfile.lock") for _, n, v in pk], False, False)
        return out.getvalue()

    def test_two_failures_in_a_row_stop_the_asking(self):
        out = self.scan()
        self.assertEqual(self.asked, ["p0", "p1"], out)
        self.assertIn("5 not yet asked of NVD", out)

    def test_an_answer_between_failures_starts_the_count_again(self):
        empty = {"totalResults": 0, "vulnerabilities": []}
        self.answers = [None, empty, None, empty]
        self.scan()
        self.assertEqual(self.asked, ["p0", "p1", "p2", "p3", "p4"])

    def test_damaged_cache_entries_are_asked_again(self):
        good = {"at": int(time.time()), "data": {"vulnerabilities": []}}
        for bad in ({"at": good["at"]}, {"data": {}}, "text", {"at": good["at"], "data": [1]}):
            with open(self.saved, "w") as f:
                json.dump({"p0": good, "p1": bad}, f)
            del self.asked[:]
            self.answers = [{"totalResults": 0, "vulnerabilities": []} for _ in range(4)]
            out = self.scan()
            self.assertEqual(self.asked, ["p1", "p2", "p3", "p4"], out)
            self.assertNotIn("could not be read", out)


if __name__ == "__main__":
    unittest.main()
