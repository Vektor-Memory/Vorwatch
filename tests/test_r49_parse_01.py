"""Manifest parsers and advisory records: nothing is dropped without a line saying so, and one bad record does
not end a scan. OSV.dev, rpm and dnf are stand-ins."""
import contextlib
import importlib.machinery
import importlib.util
import io
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader("vw49_" + name.replace("-", "_"), os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


ls = load("vorwatch-libscan")
ci = load("vorwatch-ci")

BAD = {"id": "GHSA-x", "aliases": [None, "CVE-2027-1"], "database_specific": None, "severity": [None],
       "affected": [None, "x", {"package": None}, {"package": {"name": None}, "ranges": [None]},
                    {"package": {"name": "django", "ecosystem": "PyPI"},
                     "ranges": [None, {"type": "ECOSYSTEM", "events": [None, {"introduced": "0"}, {"fixed": "2.0"}]}]}]}


def parsed(name, text):
    with tempfile.TemporaryDirectory() as d:
        os.mkdir(os.path.join(d, ".git"))
        path = os.path.join(d, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            found = ls.parse_file(path)
        return sorted((k[1], k[2]) for k in found), out.getvalue()


class Said(unittest.TestCase):
    def check(self, name, text, found, *gaps):
        got, out = parsed(name, text)
        self.assertEqual(got, found, out)
        for word in gaps:
            self.assertIn(word, out)
        if not gaps:
            self.assertEqual(out, "")

    def test_maven_group_not_filled(self):
        os.environ["VORWATCH_MAVEN_REPOS"] = ""
        self.check("pom.xml", "<project><dependencies><dependency><groupId>${j.g}</groupId><artifactId>databind</artifactId>"
                   "<version>2.9.1</version></dependency></dependencies></project>", [], "${j.g}:databind")

    def test_setup_py_list_added_to(self):
        for add in ("R.append('django==1.0')", "if x:\n    R += ['django==1.0']", "R.extend(['django==1.0'])"):
            self.check("setup.py", "from setuptools import setup\nR = []\n%s\nsetup(install_requires=R)\n" % add,
                       [], "R is added to by code")

    def test_setup_py_options(self):
        self.check("setup.py", "from setuptools import setup\nc = {'install_requires': ['django==1.0']}\nsetup(**c)\n",
                   [("django", "1.0")])
        self.check("setup.py", "from setuptools import setup\nsetup(**options('install_requires'))\n", [], "built by code")
        self.check("setup.py", "install_requires = ['django==1.0']\nrun(install_requires)\n", [], "no setup() call")

    def test_gradle_forms(self):
        self.check("build.gradle", "dependencies {\n implementation 'g:a:[1.0,2.0)'\n api 'g:b:latest.release'\n"
                   " implementation group: 'g', name: 'c'\n implementation(\"g\", \"d\", \"1.0\")\n}\n",
                   [("g:d", "1.0")], "(g:a, g:b, g:c)")

    def test_nuget_property_by_condition(self):
        group = "<PropertyGroup Condition=\"'$(TargetFramework)'=='%s'\"><V>%s</V></PropertyGroup>"
        ref = "<ItemGroup><PackageReference Include=\"Json\" Version=\"$(V)\"/></ItemGroup></Project>"
        self.check("App.csproj", "<Project>" + group % ("net48", "9.0.1") + group % ("net8.0", "13.0.3") + ref, [], "Json")
        default = "<PropertyGroup><V>13.0.3</V></PropertyGroup><PropertyGroup Condition=\"'$(V)'==''\"><V>1.0.0</V></PropertyGroup>"
        self.check("App.csproj", "<Project>" + default + ref, [("Json", "13.0.3")])


class Records(unittest.TestCase):
    def test_library_scan_keeps_every_finding(self):
        with tempfile.TemporaryDirectory() as d:
            os.mkdir(os.path.join(d, ".git"))
            with open(os.path.join(d, "requirements.txt"), "w") as f:
                f.write("django==1.0\n")

            def post(path, body, timeout=0):
                return {"vulns": [{"id": "x"}]} if path == "/query" else {"results": [{"vulns": [{"id": "GHSA-x"}]}]}

            ls.post, ls.get = post, lambda path, timeout=0: dict(BAD)
            ls.ROOTS, ls.CACHE = [d], os.path.join(d, "cache.json")
            os.environ["VORWATCH_PAR_NO_PIP"] = "1"
            os.environ.pop("VORWATCH_OSV_DB", None)
            ls.trivy_added = lambda pk: []
            out, argv = io.StringIO(), sys.argv
            sys.argv = ["vorwatch-libscan"]
            try:
                with contextlib.redirect_stdout(out):
                    ls.main()
            finally:
                sys.argv = argv
            find = [l.split("\t") for l in out.getvalue().splitlines() if l.startswith("FIND\t")]
            self.assertEqual([(f[4], f[6], f[8]) for f in find], [("GHSA-x", "2.0", "CVE-2027-1")], out.getvalue())
            self.assertIn("OK\tcomplete", out.getvalue())

    def test_rpm_host_scan(self):
        image = load("vorwatch-imagescan")

        def post(path, body, timeout=0):
            if path == "/query":
                return {"vulns": [{"id": "x"}]}
            return {"results": [{"vulns": [{"id": "RLSA-x"}]} for _ in body["queries"]]}

        bad = {"id": "RLSA-x", "affected": [None, {"package": {"name": "openssl", "ecosystem": "Rocky Linux:9"},
               "ranges": [None, {"type": "ECOSYSTEM", "events": [None, {"introduced": "0"}, {"fixed": "0:3.0.1-1.el9"}]}]}]}
        image.libscan.post, image.libscan.get = post, lambda path, timeout=0: dict(bad)
        image.cloud.allowed, image.cloud.record = lambda s: (True, ""), lambda *a: None
        lines = image.host_scan({"ID": "rocky", "VERSION_ID": "9.3"},
                                lambda argv: (0, "openssl\t3.0.0-1.el9\topenssl-3.0.0-1.el9.src.rpm\n", ""))
        self.assertTrue(any(l.startswith("FIND\t") and "0:3.0.1-1.el9" in l for l in lines), lines)

    def test_amazon_extras_advisories(self):
        ids = ["ALAS2KERNEL-5.10-2027-001", "ALAS2MARIADB10.5-2027-002", "ALAS2NITRO-ENCLAVES-2027-003", "ALAS2-2027-004"]
        listed = "".join("%s important/Sec. p%d-1.0-1.amzn2.x86_64\n" % (v, i) for i, v in enumerate(ids))
        finds, known = ls.dnf_system(lambda argv: (0, "" if "cves" in argv else listed if argv[0] == "yum" else "", ""), "yum")
        self.assertEqual(sorted(f[2] for f in finds), sorted(ids))


class CI(unittest.TestCase):
    def test_gap_lines_stay(self):
        for gap in ("2 folder(s) could not be read, first: /x",
                    "copied libraries: 1 not compared, the version is not a released one or the file could not be read"):
            self.assertEqual(ci.lib_gaps("GAP\t" + gap, "")[0], "ERR\tlibs\t" + gap)


if __name__ == "__main__":
    unittest.main()
