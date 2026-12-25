#!/usr/bin/env python3
"""vorwatch-fixplan against fixture projects and a fake OSV. No network."""
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
_l = importlib.machinery.SourceFileLoader("fp", os.path.join(HERE, "..", "bin", "vorwatch-fixplan"))
fp = importlib.util.module_from_spec(importlib.util.spec_from_loader("fp", _l))
_l.exec_module(fp)


def adv(name, eco, *fixed):
    events = [{"introduced": "0"}] + [{"fixed": f} for f in fixed]
    return {"affected": [{"package": {"name": name, "ecosystem": eco}, "ranges": [{"type": "SEMVER", "events": events}]}]}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = self.tmp.name
        self.vulns, self.still, self.down = {}, {}, False
        fp.libscan.ROOTS = [self.dir]
        fp.libscan.CACHE = os.path.join(self.dir, "none.json")
        fp.libscan.get = self.get
        fp.libscan.post = self.post

    def get(self, path, **kw):
        if self.down:
            raise OSError("down")
        return self.vulns[path.split("/")[-1]]

    def post(self, path, body, **kw):
        if self.down:
            raise OSError("down")
        return {"results": [{"vulns": [{"id": i} for i in self.still.get(q["version"], [])]} for q in body["queries"]]}

    def file(self, name, text):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text if isinstance(text, str) else json.dumps(text))
        return path

    def run_plan(self, *finds, end="OK\tcomplete\n"):
        lines = ["FIND\t%s\t%s\t%s\t%s\tHIGH\tx\t%s\t\n" % f for f in finds] + [end]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = fp.main(lines)
        return code, out.getvalue()

    def npm(self):
        return self.file("package-lock.json", {"packages": {
            "": {"dependencies": {"a": "^1"}},
            "node_modules/a": {"version": "1.0.0"}, "node_modules/b": {"version": "1.0.0"}}})


class Plan(Base):
    def test_direct_and_transitive(self):
        lock = self.npm()
        self.vulns = {"X": adv("a", "npm", "1.2.0"), "Y": adv("b", "npm", "1.0.1")}
        code, out = self.run_plan(("npm", "a", "1.0.0", "X", lock), ("npm", "b", "1.0.0", "Y", lock))
        self.assertEqual(code, 0)
        self.assertIn("a 1.0.0 [npm, direct]", out)
        self.assertIn("npm install a@1.2.0", out)
        self.assertIn("b 1.0.0 [npm, transitive]", out)
        self.assertIn('"overrides"', out)

    def test_lowest_clean_version_not_lowest_fix(self):
        lock = self.npm()
        self.vulns = {"X": adv("a", "npm", "1.2.0"), "Y": adv("a", "npm", "1.10.0"), "Z": adv("a", "npm", "2.0.0")}
        self.still = {"1.2.0": ["Y"], "1.10.0": ["Z"]}      # Z came in later than 1.0.0
        self.assertIn("minimum safe: 2.0.0 (major version change)", self.run_plan(
            ("npm", "a", "1.0.0", "X", lock), ("npm", "a", "1.0.0", "Y", lock))[1])

    def test_no_fix(self):
        lock = self.npm()
        self.vulns = {"X": adv("a", "npm")}
        out = self.run_plan(("npm", "a", "1.0.0", "X", lock))[1]
        self.assertIn("NO FIX", out)
        self.assertNotIn("run:", out)

    def test_partial_fix(self):
        lock = self.npm()
        self.vulns = {"X": adv("a", "npm", "1.2.0"), "N": adv("a", "npm")}
        self.still = {"1.2.0": ["N"]}
        out = self.run_plan(("npm", "a", "1.0.0", "X", lock), ("npm", "a", "1.0.0", "N", lock))[1]
        self.assertIn("STILL OPEN, no fix listed: N", out)

    def test_unreachable_is_not_checked(self):
        lock = self.npm()
        self.down = True
        code, out = self.run_plan(("npm", "a", "1.0.0", "X", lock))
        self.assertEqual(code, 2)
        self.assertIn("not checked", out)
        self.assertNotIn("minimum safe", out)

    def test_unfinished_or_failed_scan(self):
        for end in ("", "ERR\tOSV.dev could not be reached\n"):
            code, out = self.run_plan(end=end)
            self.assertEqual(code, 2)
            self.assertIn("NOT CHECKED", out)

    def test_every_lockfile_with_the_package(self):
        lock = self.npm()
        os.mkdir(os.path.join(self.dir, "two"))
        other = self.file(os.path.join("two", "package-lock.json"), {"packages": {"node_modules/a": {"version": "1.0.0"}}})
        self.vulns = {"X": adv("a", "npm", "1.2.0")}
        out = self.run_plan(("npm", "a", "1.0.0", "X", lock))[1]
        self.assertIn("== " + other, out)

    def test_nothing_is_written(self):
        lock = self.npm()
        self.vulns = {"X": adv("a", "npm", "1.2.0")}
        before = {n: open(os.path.join(self.dir, n), "rb").read() for n in os.listdir(self.dir)}
        self.run_plan(("npm", "a", "1.0.0", "X", lock))
        self.assertEqual(before, {n: open(os.path.join(self.dir, n), "rb").read() for n in os.listdir(self.dir)})

    def test_go_indirect_and_requirements(self):
        mod = self.file("go.mod", "require (\n\texample.com/m v1.0.0 // indirect\n)\n")
        req = self.file("requirements.txt", "Django==3.0\n")
        self.vulns = {"G": adv("example.com/m", "Go", "1.1.0"), "P": adv("django", "PyPI", "3.2.0")}
        out = self.run_plan(("Go", "example.com/m", "1.0.0", "G", mod), ("PyPI", "Django", "3.0", "P", req))[1]
        self.assertIn("[Go, transitive]", out)
        self.assertIn("go get example.com/m@v1.1.0", out)
        self.assertIn("set Django==3.2.0 in requirements.txt", out)


class Injection(Base):
    BAD = ["a; rm -rf /", "$(id)", "`id`", "a|sh", "a&b", "-g", "--registry=http://x", "a b", "a>f", "a'b", "git+http://x/y"]

    def test_bad_names_give_no_command(self):
        for eco in fp.NAMES:
            for name in self.BAD:
                self.assertIsNone(fp.command(eco, name, "1.0.0", "1.1.0", "/p/go.mod", "direct")[0], (eco, name))

    def test_bad_versions_give_no_command(self):
        for v in ("1;id", "1 && id", "$(id)", "-1", "1\nid"):
            self.assertIsNone(fp.command("npm", "a", v, "1.1.0", "/p/package-lock.json", "direct")[0])
            self.assertIsNone(fp.command("npm", "a", "1.0.0", v, "/p/package-lock.json", "direct")[0])

    def test_folder_is_quoted(self):
        path = os.path.join(os.path.abspath(os.sep), "x; id", "package-lock.json")
        self.assertIn("cd '%s' && " % os.path.dirname(path), fp.command("npm", "a", "1.0.0", "1.1.0", path, "direct")[0])


class Order(unittest.TestCase):
    def test_order(self):
        for low, high in (("1.9.0", "1.10.0"), ("2.0.0-rc.1", "2.0.0"), ("2.0.0", "2.0.0.post1"), ("1.0a1", "1.0b1"),
                          ("1.0", "1.0.1")):
            self.assertLess(fp.order(low), fp.order(high), (low, high))


if __name__ == "__main__":
    unittest.main()
