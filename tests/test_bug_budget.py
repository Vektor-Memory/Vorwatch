#!/usr/bin/env python3
"""A check that stops at a limit or cannot read something reports ERR, not only STAT and not nothing."""
import importlib.machinery, importlib.util, io, os, sys, tempfile, unittest
from contextlib import redirect_stdout

BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


app = load("vorwatch-appscan")


class Budget(unittest.TestCase):
    def test_cross_file_limits_are_errors_without_a_gate(self):
        os.environ.pop("VORWATCH_APP_GATE", None)
        for gap in ("a file was only partly followed (step limit)", "script files: stopped at the file limit",
                    "x.js: not read (too large)", "x.py: not analysed (KeyError)"):
            scan = app.Scan.__new__(app.Scan)
            scan.errors = []
            app.report_gaps(scan, [gap])
            self.assertEqual(len(scan.errors), 1, gap)

    def test_cut_file_is_said_once(self):
        scan = app.Scan.__new__(app.Scan)
        scan.errors = []
        with tempfile.TemporaryDirectory() as d:
            for name, size in (("a.txt", app.MAX_READ + 5), ("b.txt", app.MAX_READ + 5), ("c.txt", app.MAX_READ)):
                with open(os.path.join(d, name), "wb") as f:
                    f.write(b"x" * size)
                self.assertEqual(len(scan.read(os.path.join(d, name), "env")), app.MAX_READ)
            self.assertIsNone(scan.read(os.path.join(d, "gone"), "env"))
        self.assertEqual(len(scan.errors), 1, scan.errors)

    def test_unread_go_program_is_an_error(self):
        gobin = load("vorwatch-gobin")
        out = io.StringIO()
        with redirect_stdout(out):
            code = gobin.main(["--list", os.path.join(BIN, "no-such-folder")])
        self.assertEqual(code, 2)
        self.assertIn("ERR\t", out.getvalue())


    def test_project_too_large_to_index_is_an_error(self):
        scan = app.Scan.__new__(app.Scan)
        scan.errors = []
        app.report_gaps(scan, [load("vorwatch-flowcore").PARTIAL % ("php", 3000)])
        self.assertEqual(len(scan.errors), 1, scan.errors)

    def test_js_class_list_cut_is_said(self):
        js = load("vorwatch-jsflow")
        with tempfile.TemporaryDirectory() as d:
            for name in ("a.js", "b.js"):
                with open(os.path.join(d, name), "w") as f:
                    f.write("class X extends Y {}\n")
            root = os.path.realpath(d)
            js.heirs_in(root)
            self.assertNotIn(root, js.UNLISTED)
            js.HEIRS.clear()
            js.MAX_INDEXED = 1
            js.heirs_in(root)
            self.assertIn(root, js.UNLISTED)

    def test_ci_counts_unfetched_advisory_detail_as_not_checked(self):
        ci = load("vorwatch-ci")
        out, _ = ci.lib_gaps("GAP\tdetail of 3 advisories was not fetched (limit), so ...\nOK\tcomplete", "")
        self.assertTrue(out.startswith("ERR\tlibs\t"), out)
        self.assertEqual(ci.lib_gaps("OK\tcomplete", "")[0], "OK\tcomplete")


if __name__ == "__main__":
    unittest.main()
