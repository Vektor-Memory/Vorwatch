#!/usr/bin/env python3
"""vorwatch-deepsecrets: synthetic secrets in a throwaway repository and hand-built images"""
import gzip
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-deepsecrets")
# built from pieces so this file holds no token shape
AWS = "AKIA" + "Q7XK2MNP4RTV8WZB"
GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"


def run(*args, **env):
    return subprocess.run([sys.executable, SCRIPT, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, env=dict(os.environ, **env), timeout=60)


def add(tar, name, data):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    tar.addfile(info, io.BytesIO(data))


def layer(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as t:
        for name, text in files.items():
            add(t, name, text.encode())
    return gzip.compress(out.getvalue())


class Deep(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args):
        subprocess.run(["git", "-C", self.dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                        "-c", "commit.gpgsign=false", *args], check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)

    def repo(self):
        self.git("init", "-q")
        path = os.path.join(self.dir, "settings.py")
        with open(path, "w") as f:
            f.write("a = 1\nkey = '%s'\n" % AWS)
        self.git("add", "-A")
        self.git("commit", "-qm", "one")
        with open(path, "w") as f:
            f.write("a = 1\n")
        self.git("commit", "-qam", "two")

    def test_removed_secret_is_found_and_not_printed(self):
        self.repo()
        r = run("history", self.dir, "--json")
        self.assertEqual(r.returncode, 1, r.stderr)
        found = json.loads(r.stdout)["findings"]
        self.assertEqual([(f["path"], f["line"]) for f in found], [("settings.py", 2)])
        self.assertNotIn(AWS, r.stdout + r.stderr)

    def test_limits_are_reported(self):
        self.repo()
        for env in ({"VORWATCH_DEEP_MB": "0.00001"}, {"VORWATCH_DEEP_SECONDS": "0"}):
            r = run("history", self.dir, **env)
            self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
            self.assertIn("stopped early", r.stdout)

    def image(self):
        first = layer({"app/.env": "TOKEN=%s\n" % GH})
        second = layer({"app/.wh..env": ""})
        config = json.dumps({"config": {"Env": ["AWS_ID=" + AWS]}, "history": []}).encode()
        path = os.path.join(self.dir, "image.tar")
        with tarfile.open(path, "w") as t:
            add(t, "manifest.json", json.dumps([{"Config": "c.json", "Layers": ["1.tar", "2.tar"]}]).encode())
            add(t, "c.json", config)
            add(t, "1.tar", first)
            add(t, "2.tar", second)
        return path

    def test_deleted_layer_file_and_config(self):
        r = run("image", self.image())
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("layer 1\tapp/.env:1", r.stdout)
        self.assertIn("image config", r.stdout)
        self.assertNotIn(GH, r.stdout + r.stderr)
        self.assertNotIn(AWS, r.stdout + r.stderr)

    def test_not_an_image(self):
        path = os.path.join(self.dir, "x.tar")
        with tarfile.open(path, "w") as t:
            add(t, "a", b"a")
        self.assertEqual(run("image", path).returncode, 2)


if __name__ == "__main__":
    unittest.main()
