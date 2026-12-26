"""hostile inputs: python -I test_security.py"""
import contextlib
import gzip
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
PKG = os.path.join(HERE, "..")
BIN = os.path.join(PKG, "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader("sec_" + name.replace("-", "_"), os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def quietly(fn, *args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        result = fn(*args)
    return result, out.getvalue()


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def put(self, name, text):
        path = os.path.join(self.tmp, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        return path


class Lockfiles(Base):
    def test_a_huge_file_is_not_read(self):
        lib = load("vorwatch-libscan")
        lib.MAX_INPUT = 10
        found, out = quietly(lib.parse_file, self.put("requirements.txt", "requests==2.0.0\n" * 5))
        self.assertEqual(found, {})
        self.assertIn("ERR\t", out)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs named pipes")
    def test_a_pipe_does_not_hang(self):
        for name in ("requirements.txt", "package-lock.json", "Cargo.lock", "pom.xml"):
            os.mkfifo(os.path.join(self.tmp, name))
        env = dict(os.environ, VORWATCH_PAR_ROOTS=self.tmp, VORWATCH_PAR_NO_PIP="1")
        for tool, args in (("sbom", []), ("taint", [self.tmp]), ("cflow", [self.tmp]), ("csflow", [self.tmp])):
            for name in ("a.py", "a.c", "a.cs"):
                if not os.path.exists(os.path.join(self.tmp, name)):
                    os.mkfifo(os.path.join(self.tmp, name))
            subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-" + tool)] + args, env=env, cwd=self.tmp,
                           capture_output=True, timeout=30)

    def test_names_cannot_forge_output_lines(self):
        lib = load("vorwatch-libscan")
        self.assertNotRegex(lib.field("a\nOK\tself-test"), r"[\n\t]")
        gc = load("vorwatch-gcommon")
        self.assertNotRegex(gc.vwp.clean("a\x1b[2J\rb"), r"[\x00-\x1f]")

    def test_one_bad_file_does_not_end_the_scan(self):
        lib = load("vorwatch-libscan")
        bad = self.put("package-lock.json", '{"packages": {"node_modules/a": {"version": ["1"]}}}')
        found, out = quietly(lib.parse_file, bad)
        self.assertEqual(found, {})
        self.assertIn("ERR\t", out)

    def test_hostile_sarif(self):
        gc = load("vorwatch-gcommon")
        bad = {"runs": [{"tool": {"driver": {"name": "x\ny"}}, "results": [
            {"ruleId": "r", "locations": [{"physicalLocation": {"region": {"startLine": "9"}}}]}]}]}
        finds, _, _ = gc.read_inputs([self.put("a.sarif", json.dumps(bad))])
        self.assertEqual((finds[0]["line"], finds[0]["tool"]), (0, "x y"))
        finds, problems, _ = gc.read_inputs([self.put("b.sarif", '{"runs": ' + "[" * 200000)])
        self.assertEqual((finds, len(problems)), ([], 1))


class Images(Base):
    def setUp(self):
        super().setUp()
        self.im = load("vorwatch-imagescan")

    def rpmdb(self, statement):
        path = os.path.join(self.tmp, "db")
        db = sqlite3.connect(path)
        db.executescript(statement)
        db.commit()
        db.close()
        with open(path, "rb") as f:
            return f.read()

    def test_a_database_cannot_run_for_ever(self):
        for statement in ("CREATE VIEW Packages(blob) AS WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x FROM r) "
                          "SELECT x FROM r",
                          "CREATE TABLE Packages(a, blob AS (zeroblob(900000000))); INSERT INTO Packages(a) VALUES (1)"):
            notes = set()
            self.assertEqual(self.im.rpm_packages("var/lib/rpm/rpmdb.sqlite", self.rpmdb(statement), None, notes), [])
            self.assertTrue(any("could not be read" in n for n in notes), notes)
            os.remove(os.path.join(self.tmp, "db"))

    def test_a_giant_tar_header_is_refused(self):
        head = tarfile.TarInfo("x")
        head.type, head.size = tarfile.GNUTYPE_LONGNAME, 4 * 1024 ** 3
        bomb = io.BytesIO(gzip.compress(head.tobuf(tarfile.GNU_FORMAT) + b"\0" * 4096))
        with self.assertRaises(ValueError):
            list(self.im.layer_members(bomb))

    def test_project_files_cannot_read_outside(self):
        outside = self.put("outside/Directory.Build.props", "<Project><PropertyGroup><V>9.9.9</V></PropertyGroup></Project>")
        self.assertTrue(outside)
        inside = os.path.join(self.tmp, "outside", "work")
        os.makedirs(inside)
        self.im.libscan.CONFINE = inside
        props, _ = quietly(self.im.libscan._nuget_context, inside)
        self.assertEqual(props[0], {})


class Senders(Base):
    def test_a_failed_send_never_prints_the_address(self):
        sch = load("vorwatch-schedule")
        cloud = sch.rv.vwg.load("vorwatch-cloud")
        cloud.call = mock.Mock(side_effect=ValueError("URL can't contain control characters. '/botSECRET/x'"))
        sch.rv.vwg.load = lambda name: cloud
        env = {"VORWATCH_TELEGRAM_BOT_TOKEN": "SECRET", "VORWATCH_TELEGRAM_CHAT_ID": "1"}
        with mock.patch.dict(os.environ, env):
            with self.assertRaises(ValueError) as caught:
                sch.deliver({"name": "n"}, "telegram", [("p", "x")])
            self.assertNotIn("SECRET", str(caught.exception))
            with mock.patch.dict(os.environ, {"VORWATCH_TELEGRAM_API_BASE": "https://evil.example"}):
                with self.assertRaisesRegex(ValueError, "another host"):
                    sch.deliver({"name": "n"}, "telegram", [("p", "x")])


class Ci(Base):
    def test_a_link_in_the_reports_folder_is_not_written_through(self):
        target = self.put("victim", "keep")
        repo, out = os.path.join(self.tmp, "repo"), os.path.join(self.tmp, "repo", "out")
        os.makedirs(out)
        try:
            os.symlink(target, os.path.join(out, "vorwatch.sarif"))
        except (OSError, NotImplementedError):
            self.skipTest("links cannot be made here")
        subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), repo, "--out", out],
                       capture_output=True, timeout=300)
        with open(target) as f:
            self.assertEqual(f.read(), "keep")


class Setup(Base):
    def read(self, *parts):
        with open(os.path.join(PKG, *parts), encoding="utf-8") as f:
            return f.read()

    def test_ci_template_actions_are_pinned_to_known_commits(self):
        # each hash was read from the action's own repository (git ls-remote --tags)
        known = {"actions/checkout": ("11d5960a326750d5838078e36cf38b85af677262", "v4.4.0"),
                 "actions/upload-artifact": ("ea165f8d65b6e75b540449e92b4886f43607fa02", "v4.6.2"),
                 "github/codeql-action/upload-sarif": ("536ab0cf61cdc964bbc218ac93b5274e7c297b2c", "v4.39.7")}
        seen = set()
        for name in os.listdir(os.path.join(PKG, "ci-templates")):
            for line in self.read("ci-templates", name).splitlines():
                if re.match(r"\s*-?\s*uses:", line):
                    m = re.match(r"\s*-?\s*uses: ([^@\s]+)@([0-9a-f]{40}) # (v[\d.]+)$", line)
                    self.assertTrue(m, "%s: %s" % (name, line))
                    self.assertEqual(known.get(m.group(1)), m.group(2, 3), name)
                    seen.add(m.group(1))
        self.assertEqual(seen, set(known))

    @unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0 and shutil.which("sudo"), "needs root and sudo")
    def test_sudo_on_an_install_in_the_callers_folder_runs_as_the_caller(self):
        os.chmod(self.tmp, 0o755)
        shutil.copytree(BIN, os.path.join(self.tmp, "bin"))
        data = os.path.join(self.tmp, "data")
        os.mkdir(data)
        conf = self.put("vorwatch.conf", 'VORWATCH_DIR="%s"\nid -u > "%s/ran-as"\n' % (data, data))
        os.chmod(conf, 0o640)
        for path in (conf, data):
            os.chown(path, 65534, 65534)
        env = dict(os.environ, SUDO_UID="65534", HOME=self.tmp, VORWATCH_CONFIG=conf)
        r = subprocess.run(["bash", os.path.join(self.tmp, "bin", "vorwatch"), "status"], env=env,
                           capture_output=True, text=True, timeout=60)
        self.assertIn("data dir: " + data, r.stdout, r.stderr)
        with open(os.path.join(data, "ran-as")) as f:   # root never ran that file
            self.assertEqual(f.read().strip(), "65534")

    @unittest.skipIf(os.name == "nt", "needs file modes")
    def test_install_defaults_writes_a_private_config(self):
        block = re.search(r'(?s)if \[ "\$MODE" = "--defaults" \]; then\n(.*?)\nelif ', self.read("install.sh")).group(1)
        block = block.replace("/etc/vorwatch/", self.tmp + "/")
        self.put("vorwatch.conf.example", "A=1\n")
        os.chmod(os.path.join(self.tmp, "vorwatch.conf.example"), 0o644)
        src = os.path.join(self.tmp, "src")
        os.makedirs(src)
        shutil.copy(os.path.join(self.tmp, "vorwatch.conf.example"), src)
        own = re.search(r'(?ms)^own_config\(\) \{.*?^\}', self.read("install.sh")).group(0).replace("/etc/vorwatch/", self.tmp + "/")
        script = 'umask 022\nSCRIPT_DIR="%s"\nSUDO_USER="$(id -un)"\n%s\n%s\n' % (src, own, block)
        subprocess.run(["bash", "-c", script], check=True, capture_output=True)
        self.assertEqual(os.stat(os.path.join(self.tmp, "vorwatch.conf")).st_mode & 0o007, 0)   # no one else reads the keys


if __name__ == "__main__":
    unittest.main()
