#!/usr/bin/env python3
"""secrets inside zip, tar and base64: rank, history, limits. All values are made here from pieces."""
import base64
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
AWS = "AKIA" + "Q7XK2MNP4RTV8WZB"
NPM = "npm_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"[:36]
URL = "postgres://svc:" + "q7Rf-Lm2x9Tz" + "@db.internal/app"


def b64(text, times=1):
    for _ in range(times):
        text = base64.b64encode(text.encode()).decode()
    return text


def zipped(files):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in files.items():
            z.writestr(name, text)
    return out.getvalue()


def tarred(files, mode="w:gz"):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode=mode) as t:
        for name, text in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(text)
            t.addfile(info, io.BytesIO(text.encode()))
    return out.getvalue()


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.dir = os.path.join(self.tmp.name, "app")
        os.mkdir(self.dir)

    def tearDown(self):
        self.tmp.cleanup()

    def put(self, name, data):
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())

    def run_tool(self, tool, *args, **env):
        r = subprocess.run([sys.executable, os.path.join(BIN, tool), *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           text=True, env=dict(os.environ, **env), timeout=120)
        for value in (AWS, NPM, b64(AWS), b64(NPM), b64(AWS, 2), "q7Rf-Lm2x9Tz"):
            self.assertNotIn(value, r.stdout + r.stderr)
        return r


class Rank(Base):
    def ranks(self):
        r = self.run_tool("vorwatch-secrets2", VORWATCH_PAR_ROOTS=self.dir)
        out = {}
        for row in r.stdout.splitlines():
            f = row.split("\t")
            if f[0] == "FIND":
                out[f[3].replace("\\", "/").split("/app/", 1)[-1]] = f[2]
        return out

    def test_archives_and_base64_rank_high(self):
        self.put("a.zip", zipped({"conf.py": "k = '%s'\n" % AWS}))
        self.put("b.tar.gz", tarred({"x.env": "N=%s\n" % NPM}))
        self.put("c.tar", tarred({"deep.txt": b64(NPM) + "\n"}, "w"))
        self.put("d.py", "token = '%s'\n" % b64(NPM))
        self.put("e.txt", b64(AWS, 2) + "\n")
        self.assertEqual(self.ranks(), {"a.zip!conf.py:1": "HIGH", "b.tar.gz!x.env:1": "HIGH", "c.tar!deep.txt:1": "HIGH",
                                        "d.py:1": "HIGH", "e.txt:1": "HIGH"})

    def test_what_stays_lower(self):
        self.put("u.zip", zipped({"u.py": "u = '%s'\n" % URL}))                        # not a provider key
        self.put("t.zip", zipped({"test_keys.py": "k = '%s'\n" % NPM}))                # test file inside
        self.put("tests/f.zip", zipped({"k.py": "k = '%s'\n" % NPM}))                  # test folder outside
        self.put("x.zip", zipped({"k.py": "k = '%s'\n" % ("AKIA" + "IOSFODNN7EXAMPLE")}))  # published example
        got = self.ranks()
        self.assertEqual(got.get("u.zip!u.py:1"), "MEDIUM")
        self.assertEqual((got.get("t.zip!test_keys.py:1"), got.get("tests/f.zip!k.py:1")), ("LOW", "LOW"))
        self.assertNotIn("x.zip!k.py:1", got)

    def test_high_gate_fails(self):
        self.put("a.zip", zipped({"n.py": "k = '%s'\n" % NPM}))
        out = os.path.join(self.tmp.name, "out")
        r = self.run_tool("vorwatch-ci", self.dir, "--fail-on", "HIGH", "--out", out)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        # a crash also ends with 1: the gate must have failed on this very finding
        self.assertNotIn("Traceback", r.stdout + r.stderr)
        with open(os.path.join(out, "vorwatch-triage.json"), encoding="utf-8") as f:
            found = [(e["sev"], e["path"]) for e in json.load(f)["findings"] if e["category"] == "secret"]
        self.assertIn(("HIGH", "a.zip!n.py"), found)


class History(Base):
    def git(self, *args):
        subprocess.run(["git", "-C", self.dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                        "-c", "commit.gpgsign=false", *args], check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)

    def commit(self, files):
        for name, data in files.items():
            self.put(name, data)
        self.git("add", "-A")
        self.git("commit", "-qm", "c")

    def test_removed_archives_and_base64(self):
        self.git("init", "-q")
        self.commit({"a.zip": zipped({"conf.py": "k = '%s'\n" % AWS}), "b.tar.gz": tarred({"x.env": "N=%s\n" % NPM}),
                     "d.py": "token = '%s'\n" % b64(NPM), "e.txt": b64(AWS, 2) + "\n"})
        self.git("rm", "-q", "a.zip", "b.tar.gz", "d.py", "e.txt")
        self.git("commit", "-qm", "gone")
        r = self.run_tool("vorwatch-deepsecrets", "history", self.dir)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        for where in ("a.zip!conf.py:1", "b.tar.gz!x.env:1", "d.py:1", "e.txt:1"):
            self.assertIn(where, r.stdout)
        self.assertIn("4 found\n", r.stdout)

    def test_hostile_and_limits(self):
        self.git("init", "-q")
        self.commit({"bad.zip": b"PK\x03\x04junk\0\0", "bomb.tar.gz": tarred({"big": "0" * (33 << 20)}),
                     "many.zip": zipped({"m%d" % i: "" for i in range(1001)})})
        r = self.run_tool("vorwatch-deepsecrets", "history", self.dir)
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        for note in ("bad.zip", "more than 32 MB unpacked", "more than 1000 members"):
            self.assertIn(note, r.stdout)
        for env in ({"VORWATCH_DEEP_MB": "0.00001"}, {"VORWATCH_DEEP_SECONDS": "0"}):
            self.assertEqual(self.run_tool("vorwatch-deepsecrets", "history", self.dir, **env).returncode, 3)


if __name__ == "__main__":
    unittest.main()
