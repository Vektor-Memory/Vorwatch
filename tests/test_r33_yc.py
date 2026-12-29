#!/usr/bin/env python3
"""round 33, part yc: the CI secret pass loaded the whole second secret pass again for every key in a test file (a
fixture with a few thousand made-up keys took minutes); the made-up check read the rest of a very long line once
for every value on it; an "Authorization: Basic" header whose password holds a space was no longer listed in code;
a Rust path written from the crate root (::askama::...::escape) lost its escaping. Made-up values only."""
import base64
import importlib.machinery
import importlib.util
import os
import random
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
os.environ.setdefault("VORWATCH_BIN_DIR", BIN)


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_r33yc", os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


CI = load("vorwatch-ci")
S2 = load("vorwatch-secrets2")
ALPHA = "ABCDEFGHJKLMNPQRSTUVWXYZ234567"


def key(r):
    return "AKIA" + "".join(r.choice(ALPHA) for _ in range(16))


class CiSecondPassLoadedOnce(unittest.TestCase):
    def test_many_keys_in_a_test_file(self):
        r = random.Random(7)
        loads = []
        real = CI.vwg.load

        def counting(name):
            loads.append(name)
            return real(name)
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "tests", "fixtures"))
            with open(os.path.join(d, "tests", "fixtures", "keys.py"), "w") as f:
                f.write("".join('key_%d = "%s"\n' % (i, key(r)) for i in range(40)))
            CI.vwg.load = counting
            try:
                out, problem = CI.repo_secrets(d, os.path.join(d, "out"))
            finally:
                CI.vwg.load = real
        self.assertEqual(out.count("FIND\t"), 40)
        self.assertLessEqual(loads.count("vorwatch-secrets2"), 1, "the second pass was loaded %d times" % loads.count("vorwatch-secrets2"))


class LongLineMadeUp(unittest.TestCase):
    def test_linear_in_values(self):
        r = random.Random(1)
        row = "var x={" + ",".join('"example_k%d":"%s"' % (i, key(r)) for i in range(12000)) + "};"
        t = time.monotonic()
        self.assertTrue(S2.made_up(row))
        self.assertLess(time.monotonic() - t, 10.0)

    def test_comment_after_value_still_read(self):
        secret = "Zk3vQ9pLw2Rt8YbN5mXc7HdJ1sFg4Ta6"
        pad = ", ".join('"n%d": %d' % (i, i) for i in range(400))
        self.assertTrue(S2.made_up('{%s, "client_secret": "%s"}  // fake' % (pad, secret)))
        self.assertFalse(S2.made_up('{%s, "client_secret": "%s"}  // rotated' % (pad, secret)))


class BasicHeaderInCode(unittest.TestCase):
    def test_password_with_a_space_is_listed(self):
        value = base64.b64encode(b"deploy:Qr7v Lm2x9Tz").decode()
        text = 'headers = {"Authorization": "Basic %s"}\n' % value
        self.assertTrue(S2.find("src/app.py", text), "a real-looking Basic header in code was dropped")
        # the stock samples stay out
        stock = base64.b64encode(b"username:password").decode()
        self.assertFalse(S2.find("src/app.py", 'headers = {"Authorization": "Basic %s"}\n' % stock))


class RustRootPath(unittest.TestCase):
    SRC = ('use axum::{extract::Query, response::Html};\nuse std::collections::HashMap;\n'
           'async fn h1(Query(q): Query<HashMap<String, String>>) -> Html<String> {\n'
           '    let name = q.get("name").cloned().unwrap_or_default();\n'
           '    Html(format!("<p>{}</p>", ::askama::filters::escape(&name)))\n}\n'
           'async fn h2(Query(q): Query<HashMap<String, String>>) -> Html<String> {\n'
           '    let name = q.get("name").cloned().unwrap_or_default();\n'
           '    Html(format!("<p>{}</p>", ::regex::escape(&name)))\n}\n')

    def test_root_path(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.rs")
            with open(path, "w") as f:
                f.write(self.SRC)
            out = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-rsflow"), path],
                                 capture_output=True, text=True, timeout=120).stdout
        self.assertNotIn("a.rs:5\txss", out)
        self.assertIn("a.rs:9\txss", out)


if __name__ == "__main__":
    unittest.main()
