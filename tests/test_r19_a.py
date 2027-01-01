#!/usr/bin/env python3
"""round 19 (part a): two blockers in vorwatch-javaflow. Synthetic, offline.

1. A ProcessBuilder made in both arms of an if/else, each arm calling command(): the joined builder carried the flag
   False and start() crashed (AttributeError), so the whole file was "stopped with an error" and safe code failed the gate.
2. A method too long to follow within the step budget (or past the file's time limit) was dropped without a word: a
   command sink after 6000 padding lines passed the gate with exit 0. Now the file is named as not followed."""
import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


J = ("import org.springframework.web.bind.annotation.*;\nimport java.util.*;\n@RestController\npublic class A {\n@GetMapping(\"/a\")\n"
     "public String a(@RequestParam String q, @RequestParam boolean b) throws Exception {\n%s\nreturn \"\";\n}\n}\n")
BRANCH_HOLE = ('ProcessBuilder pb; if (b) { pb = new ProcessBuilder("sh", "-c"); pb.command().add(q); } '
               'else { pb = new ProcessBuilder("sh", "-c"); pb.command().add(q); } pb.start();')
BRANCH_HOLE2 = ('ProcessBuilder pb; if (b) { pb = new ProcessBuilder("ping"); pb.command().add(0, q); } '
                'else { pb = new ProcessBuilder("ping"); pb.command(); } pb.start();')
BRANCH_SAFE = ('ProcessBuilder pb; if (b) { pb = new ProcessBuilder("ping"); pb.command().add(q); } '
               'else { pb = new ProcessBuilder("ping"); pb.command().add("x"); } pb.start();')
PAD = "int x = 0;\n" + "x = x + 1;\n" * 6000


def gate(name, text):
    with tempfile.TemporaryDirectory() as d:
        os.mkdir(os.path.join(d, "s"))
        with open(os.path.join(d, "s", name), "w") as f:
            f.write(text)
        env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
        env["HOME"] = d
        p = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), os.path.join(d, "s"), "--fail-on", "HIGH",
                            "--out", os.path.join(d, "o")], env=env, capture_output=True, text=True, timeout=300)
        return p.returncode, p.stdout + p.stderr


class Branches(unittest.TestCase):
    def test_no_crash_and_found(self):
        jf = load("vorwatch-javaflow")
        for body in (BRANCH_HOLE, BRANCH_HOLE2):
            with self.subTest(body=body):
                with tempfile.TemporaryDirectory() as d:
                    path = os.path.join(d, "A.java")
                    with open(path, "w") as f:
                        f.write(J % body)
                    got = jf.Flow(jf.Project(d)).scan_file(path)     # raised AttributeError before
                    self.assertIn("command", {r for r, _, _ in got or ()})

    def test_gate(self):
        self.assertEqual(gate("A.java", J % BRANCH_HOLE)[0], 1)
        code, out = gate("A.java", J % BRANCH_SAFE)
        self.assertEqual(code, 0, out)


class Budget(unittest.TestCase):
    def test_padded_method_is_not_a_quiet_pass(self):
        for sink in ('Runtime.getRuntime().exec(q);', 'new ProcessBuilder("sh", "-c", q).start();'):
            with self.subTest(sink=sink):
                code, out = gate("A.java", J % (PAD + sink))
                self.assertNotEqual(code, 0, out)
                self.assertIn("not checked", out)

    def test_short_method_still_followed(self):
        jf = load("vorwatch-javaflow")
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "A.java")
            with open(path, "w") as f:
                f.write(J % ("int x = 0;\n" + "x = x + 1;\n" * 200 + 'new ProcessBuilder("sh", "-c", q).start();'))
            self.assertIn("command", {r for r, _, _ in jf.Flow(jf.Project(d)).scan_file(path) or ()})

    def test_padded_method_without_sink_words_stays_read(self):
        jf = load("vorwatch-javaflow")
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "A.java")
            with open(path, "w") as f:
                f.write("class B {\nvoid pad() {\nint x = 1;\n" + "x = x + 1;\n" * 6000 + "}\n"
                        "void m() throws Exception { Runtime.getRuntime().exec(\"ls\"); }\n}\n")
            self.assertIsNotNone(jf.Flow(jf.Project(d)).scan_file(path))


if __name__ == "__main__":
    unittest.main()
