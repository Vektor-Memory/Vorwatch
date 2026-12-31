"""vorwatch-cvehistory: found and gone dates, "not checked", and fix commands that cannot be injected."""
import importlib.machinery
import importlib.util
import io
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.dont_write_bytecode = True
HELPER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-cvehistory")
loader = importlib.machinery.SourceFileLoader("cvehistory", HELPER)
h = importlib.util.module_from_spec(importlib.util.spec_from_loader("cvehistory", loader))
loader.exec_module(h)

FIND = "FIND\tnpm\tleft-pad\t1.0.0\tGHSA-a\tHIGH\t1.3.0\t/srv/a/package-lock.json\tCVE-2099-1"
ROOTS = ["/srv"]


class History(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def one(self):
        return h.load(self.d)["entries"][0]

    def rec(self, lines, day, **k):
        k.setdefault("roots", ROOTS)
        h.record(self.d, "libs", lines, day, **k)

    def test_found_then_gone_then_back(self):
        self.rec([FIND], "2099-01-01")
        self.rec([FIND], "2099-01-02")
        self.assertEqual((self.one()["first_seen"], self.one()["last_seen"], self.one()["status"]), ("2099-01-01", "2099-01-02", "open"))
        self.rec([], "2099-01-03")
        self.assertEqual((self.one()["status"], self.one()["gone"]), ("gone", "2099-01-03"))
        self.rec([FIND], "2099-01-04")
        self.assertEqual([e["status"] for e in h.load(self.d)["entries"]], ["gone", "open"])

    def test_not_checked_is_never_gone(self):
        self.rec([FIND], "2099-01-01")
        for lines, kw in (([], {"not_checked": True}), (["GAP\t/srv/a/package-lock.json: 1 skipped"], {}),
                          (["GAP\tnpm: 3 package(s) listed but not checked"], {}), (["ERR\tx"], {}),
                          ([], {"partial": True}), ([], {"roots": ["/opt"]})):
            self.rec([FIND], "2099-01-01")
            self.rec(lines, "2099-01-02", **kw)
            self.assertEqual((self.one()["status"], self.one()["gone"]), ("not_checked", ""), (lines, kw))

    def test_folder_not_searched_is_not_gone_while_the_file_is_there(self):
        lock = os.path.join(self.d, "old-backup", "package-lock.json")
        os.makedirs(os.path.dirname(lock))
        open(lock, "w").close()
        find = FIND.split("\t")
        find[7] = lock.replace(os.sep, "/")
        self.rec(["\t".join(find)], "2099-01-01", roots=[self.d])
        skipped = ["UNSEARCHED\t" + os.path.dirname(find[7])]
        self.rec(skipped, "2099-01-02", roots=[self.d])
        self.assertEqual((self.one()["status"], self.one()["gone"]), ("not_checked", ""))
        os.remove(lock)
        self.rec(skipped, "2099-01-03", roots=[self.d])
        self.assertEqual(self.one()["status"], "gone")

    def test_the_scan_names_the_folders_it_did_not_search(self):
        path = os.path.join(os.path.dirname(HELPER), "vorwatch-libscan")
        lib = importlib.util.module_from_spec(importlib.util.spec_from_loader(
            "libscan_u", importlib.machinery.SourceFileLoader("libscan_u", path)))
        lib.__spec__.loader.exec_module(lib)
        top, old = os.path.join(self.d, "a"), os.path.join(self.d, "site-backup")
        os.makedirs(top)
        os.makedirs(old)
        lib.ROOTS = [self.d.replace(os.sep, "/")]
        same = lambda ps: sorted(os.path.normpath(p) for p in ps)
        for depth, passed_over in ((0, [top, old]), (7, [old])):     # too deep, then only the backup
            lib.DEPTH = depth
            lib.walk_lockfiles([])
            self.assertEqual(same(lib.UNSEARCHED), same(passed_over))

    def test_system_packages(self):
        name = os.path.join(self.d, "vuln-cache.txt")
        with open(name, "w") as f:
            f.write("# cached at 1\nopenssl 3.0.2-1: UBUNTU-CVE-2099-2\n")
        self.assertEqual(h.main(["record", self.d, "os"]), 0)
        self.assertEqual((self.one()["id"], self.one()["package"], self.one()["status"]), ("CVE-2099-2", "os:openssl", "open"))
        with open(name, "w") as f:
            f.write("# cached at 2\n\n")
        self.assertEqual(h.main(["record", self.d, "os", "--partial"]), 0)
        self.assertEqual(self.one()["status"], "not_checked")
        self.assertEqual(h.main(["record", self.d, "os"]), 0)
        self.assertEqual(self.one()["status"], "gone")

    def test_running_is_claimed_only_when_seen(self):
        exe = os.path.join(self.d, "tool")
        with open(exe, "wb") as f:
            f.write(b"\x7fELF....")
        real = os.path.realpath(exe)
        e = dict(eco="os", name="tool", place="this server")
        use = lambda seen, files=(exe,): h.in_use(e, seen, lambda n: list(files))
        self.assertEqual(use((set(), {real: True}, False)), "running")
        self.assertEqual(use((set(), {}, True)), "installed")
        self.assertEqual(use((set(), {}, False)), "unknown")        # a process could not be read
        self.assertEqual(use((set(), {real: False}, True)), "unknown")  # same path in another mount view
        script = os.path.join(self.d, "a.py")
        open(script, "w").close()
        self.assertEqual(use((set(), {}, True), (exe, script)), "unknown")
        lib = dict(eco="npm", name="bcrypt", place="/srv/a/package-lock.json")
        self.assertEqual(h.in_use(lib, (set(), {}, True)), "unknown")
        self.assertEqual(h.in_use(lib, (set(), {"/srv/a/node_modules/bcrypt/b.node": True}, False)), "running")

    def test_unreadable_process_is_not_complete(self):
        proc = os.path.join(self.d, "proc")
        os.makedirs(os.path.join(proc, "7", "maps"))  # a folder where the file should be: cannot be read
        self.assertFalse(h.observe(proc)[2])

    def test_vex(self):
        self.rec([FIND], "2099-01-01")
        data = h.load(self.d)
        data["entries"][0]["run"] = "installed"
        make = lambda listed: h.vex(data, listed, "openvex", "2099-01-02T00:00:00Z")["statements"][0]
        self.assertEqual(make([])["status"], "affected")
        self.assertEqual(h.vex(data, [], "cyclonedx", "2099-01-02T00:00:00Z")["vulnerabilities"][0]["analysis"]["state"], "in_triage")
        mine = {"id": h.finding_id(data["entries"][0]), "state": "not_affected", "justification": "code_not_reachable",
                "detail": "not used", "by": "ada"}
        self.assertEqual(make([mine])["status"], "not_affected")
        self.assertIn("not used", make([mine])["impact_statement"])
        self.assertEqual(make([dict(mine, expires="2000-01-01")])["status"], "affected")
        self.assertEqual(make([dict(mine, detail="")])["status"], "affected")
        named = {"id": "CVE-2099-1", "package": "npm:left-pad", "state": "in_triage"}
        self.assertEqual(make([named])["status"], "under_investigation")
        data["entries"][0]["status"] = "not_checked"
        self.assertEqual(make([])["status"], "under_investigation")
        data["entries"][0]["status"] = "gone"
        self.assertEqual(h.vex(data, [], "openvex", "2099-01-02T00:00:00Z")["statements"], [])

    @unittest.skipIf(os.name == "nt", "the vorwatch script runs on Linux")
    def test_command_line(self):
        self.rec([FIND], "2099-01-01")
        env = dict(os.environ, VORWATCH_DIR=self.d, HOME=self.d)
        script = os.path.join(os.path.dirname(HELPER), "vorwatch")
        run = lambda *a: subprocess.run(["bash", script] + list(a), env=env, capture_output=True, text=True, timeout=60)
        self.assertIn('"cve": "CVE-2099-1"', run("history", "--json").stdout)
        self.assertIn("CVE-2099-1", run("history", "--csv").stdout)
        self.assertIn("npm install left-pad@1.3.0", run("fix", "cve-2099-1").stdout)
        self.assertIn('"status": "affected"', run("vex", "openvex").stdout)
        self.assertIn('"bomFormat": "CycloneDX"', run("vex", "cyclonedx").stdout)

    def test_damaged_history_is_kept(self):
        path = os.path.join(self.d, h.FILE)
        with open(path, "w") as f:
            f.write("{broken")
        self.assertEqual(h.main(["record", self.d, "libs", "--not-checked"]), 2)
        with open(path) as f:
            self.assertEqual(f.read(), "{broken")

    def test_exports_and_fix(self):
        self.rec([FIND, "FIND\tnpm\tx;rm -rf /\t1\tGHSA-b\tHIGH\t2.0.0\t/srv/b\t", "FIND\tnpm\t=cmd\t1\tGHSA-c\tLOW\t-\t=1\t"], "2099-01-01")
        entries = h.load(self.d)["entries"]
        self.assertIn('"CVE-2099-1","npm:left-pad"', h.as_csv(entries))
        self.assertIn("\"'=1\"", h.as_csv(entries))
        out = io.StringIO()
        with redirect_stdout(out):
            h.main(["fix", self.d])
        self.assertIn("npm install left-pad@1.3.0", out.getvalue())
        self.assertNotIn("rm -rf", out.getvalue().replace("# ", "\n# ").split("Nothing was run")[0].replace("npm:x;rm -rf /", ""))

    def test_commands(self):
        for args, want in VECTORS:
            self.assertEqual(h.fix_command(*args), want, args)


# the dashboard's cve.rs is tested against the same list
VECTORS = [
    (("npm", "@scope/a", "1.2.3"), "npm install @scope/a@1.2.3"),
    (("npm", "tar", "7.5.24", "global"), "npm install -g tar@7.5.24"),
    (("PyPI", "Django", "4.2.1"), 'python3 -m pip install "Django>=4.2.1"'),
    (("Go", "github.com/Masterminds/semver", "v3.2.1"), "go get github.com/Masterminds/semver@v3.2.1"),
    (("os", "openssl", "3.0.2", "dnf"), "sudo dnf upgrade openssl"),
    (("os", "openssl", "3.0.2", "trivy"), ""),
    (("npm", "a;id", "1.0.0"), ""),
    (("npm", "$(id)", "1.0.0"), ""),
    (("npm", "--registry=x", "1.0.0"), ""),
    (("npm", "a", "1.0.0 && id"), ""),
    (("npm", "a", "-"), ""),
    (("npm", "a\nid", "1.0.0"), ""),
    (("PyPI", 'a"b', "1.0"), ""),
    (("Maven", "g:a", "1.0"), ""),
]

if __name__ == "__main__":
    unittest.main()
