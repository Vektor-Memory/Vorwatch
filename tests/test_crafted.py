#!/usr/bin/env python3
"""crafted files and odd bytes: no file may use up the scan, hang it, or pass unread. Made-up code only"""
import importlib.machinery
import importlib.util
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")

PIPES = ("pipe.py", "pipe.js", "pipe.kt", "pipe.go", "pipe.yaml", "pipe.tf", ".env", "package.json", "package-lock.json", "tsconfig.json",
         "composer.lock", "go.mod", "requirements.txt", "Dockerfile", "manifest.json", "sub/tsconfig.json", "sub/lib.ts", "nginx.conf",
         "chart/values.yaml", "sub/.terraform/modules/modules.json", "no-extension")


def load(name):
    loader = importlib.machinery.SourceFileLoader("crafted_" + name.replace("-", "_"), os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


APP = load("vorwatch-appscan")
FLOWS = {ext: load("vorwatch-" + name) for ext, name in ((".kt", "ktflow"), (".swift", "swiftflow"), (".rs", "rsflow"), (".scala", "scalaflow"))}
SAMPLE = {ext: next(s[1] for s in flow.SAMPLES if s[0] == "command") + "\n" for ext, flow in FLOWS.items()}
PYTHON = "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n@app.route('/p')\ndef p():\n    os.system('ping ' + request.args.get('h'))\n"


def write(folder, files):
    for name, body in files.items():
        path = os.path.join(folder, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(body if isinstance(body, bytes) else body.encode("utf-8"))


def more(folder, seconds=60):
    """the scan of the languages vorwatch-coderules-more reads: (names of files with a finding, what was not checked)"""
    scan = APP.Scan(seconds, 1000)
    APP.check_more(scan, [folder])
    return {re.sub(r":\d+$", "", os.path.basename(f[2])) for f in scan.finds}, [m for _, m in scan.errors]


class Crafted(unittest.TestCase):
    def setUp(self):
        held = tempfile.TemporaryDirectory()
        self.addCleanup(held.cleanup)
        self.dir = os.path.realpath(held.name)

    def test_input_that_other_files_hand_out_is_followed(self):
        """files that request input cannot reach are left out, never one that gets it through calls"""
        chain = {
            ".kt": ('fun readHost(request: HttpServletRequest): String {\n    return request.getParameter("a")\n}\n',
                    "fun mid(r: Any): String {\n    return readHost(r)\n}\n",
                    'fun h(r: Any) {\n    val a = %s(r)\n    Runtime.getRuntime().exec("ping " + a)\n}\n'),
            ".rs": ("pub fn readHost(req: HttpRequest) -> String {\n    let a = req.query_string().to_string();\n    return a;\n}\n",
                    "pub fn mid(r: R) -> String {\n    return readHost(r);\n}\n",
                    'fn h(r: R) {\n    let a = %s(r);\n    Command::new("sh").arg("-c").arg(a).output();\n}\n'),
            ".swift": ('func readHost(req: Request) -> String {\n    return req.parameters.get("a")!\n}\n',
                       "func mid(r: Any) -> String {\n    return readHost(req: r)\n}\n",
                       'func h(r: Any) {\n    let a = %s(req: r)\n    let p = Process()\n    p.arguments = ["-c", a]\n}\n'),
            ".scala": ('object A {\n  def readHost(request: Request[AnyContent]): String = {\n    request.getQueryString("a").get\n  }\n}\n',
                       "object M {\n  def mid(r: Any): String = {\n    readHost(r)\n  }\n}\n",
                       'object H {\n  def h(r: Any) = {\n    val a = %s(r)\n    Runtime.getRuntime.exec("ping " + a)\n  }\n}\n')}
        for ext, (first, second, last) in chain.items():
            files = {"a" + ext: first, "m" + ext: second, "h1" + ext: last % "readHost", "h2" + ext: last % "mid", "z" + ext: last % "nothing"}
            write(self.dir, files)
            flow = FLOWS[ext].Flow(FLOWS[ext].Project(self.dir))
            found = {n for n, text in files.items() if any(r == "command" for r, *_ in flow.scan_file(os.path.join(self.dir, n), text))}
            self.assertEqual({"h1" + ext, "h2" + ext}, found)

    def test_repeated_text_is_read_in_time(self):
        for ext, flow in FLOWS.items():
            for text in ("A<" * 50000 + ">" * 50000, "A[" * 50000 + "]" * 50000, "::<A" * 30000, "\n" * 100000, ".parse()" * 12000):
                start = time.process_time()
                flow.scan_text(text)
                self.assertLess(time.process_time() - start, 15, "%s %r" % (ext, text[:8]))

    def test_generic_calls_are_still_read(self):
        for ext, line in ((".kt", "    val b = listOf<Map<String, Int?>>(a)\n    Runtime.getRuntime().exec(b)\n}"),):
            text = "fun h(request: HttpServletRequest) {\n    val a = request.getParameter(\"a\")\n" + line
            self.assertIn("command", {r for r, _ in FLOWS[ext].scan_text(text)})

    @unittest.skipUnless(hasattr(APP.signal, "setitimer"), "no timer on this system")
    def test_one_slow_file_does_not_end_the_scan(self):
        write(self.dir, {"a.kt": SAMPLE[".kt"], "b.kt": SAMPLE[".kt"] + "// slow\n", "c.kt": SAMPLE[".kt"].replace("h(", "g(")})
        helper = APP.helper

        def slowed(name):
            module = helper(name)
            if name == "vorwatch-coderules-more":
                findings = module.Followed.findings

                def slow(self, root, path, text, lines, label="java"):
                    while "// slow" in text:
                        pass
                    return findings(self, root, path, text, lines, label)
                module.Followed.findings = slow
            return module
        APP.helper, APP.FILE_SECONDS, before = slowed, 1, APP.FILE_SECONDS
        try:
            found, missed = more(self.dir)
        finally:
            APP.helper, APP.FILE_SECONDS = helper, before
        self.assertEqual({"a.kt", "b.kt", "c.kt"}, found)          # b.kt by its line rules
        self.assertEqual(1, len(missed), missed)
        self.assertIn("b.kt took too long", missed[0])

    @unittest.skipUnless(hasattr(APP.signal, "setitimer"), "no timer on this system")
    def test_a_slow_line_rule_is_named_and_the_rest_is_read(self):
        scan = APP.Scan(60, 10)
        cache, before = scan.cache, (APP.FILE_SECONDS, APP.work)

        def work(job):
            while job[1] == "slow":
                pass
            return ["done"]
        APP.FILE_SECONDS, APP.work = 1, work
        try:
            self.assertEqual([], cache.one("k1", ("lines", "slow"), scan, "x.go"))
            self.assertEqual("slow", APP.timed(("lines", "slow")))
            self.assertEqual(["done"], cache.one("k2", ("lines", "quick"), scan, "y.go"))
        finally:
            APP.FILE_SECONDS, APP.work = before
        self.assertEqual(["x.go took too long to read, so it was not checked to the end"], [m for _, m in scan.errors])

    def test_byte_order_mark_and_old_line_ends(self):
        for ext, code in SAMPLE.items():
            for kind, body in (("bom", b"\xef\xbb\xbf" + code.encode()), ("cr", code.replace("\n", "\r")), ("crlf", code.replace("\n", "\r\n")),
                               ("bomcr", b"\xef\xbb\xbf" + code.replace("\n", "\r").encode())):
                write(self.dir, {kind + ext: body})
        found, missed = more(self.dir)
        self.assertEqual({k + e for k in ("bom", "cr", "crlf", "bomcr") for e in SAMPLE}, found)
        self.assertEqual([], missed)

    def test_comment_before_a_carriage_return_hides_nothing(self):
        for ext in (".kt", ".scala", ".swift"):
            first, rest = SAMPLE[ext].split("\n", 1)
            write(self.dir, {"c" + ext: first + "\n// note\r" + rest})
        self.assertEqual({"c.kt", "c.scala", "c.swift"}, more(self.dir)[0])

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs named pipes")
    def test_pipes_are_not_opened(self):
        write(self.dir, {"main.py": PYTHON.replace("import os\n", "import os\nimport pipe\n"), "main.kt": SAMPLE[".kt"] + "fun k() { other(1) }\n",
                         "sub/main.ts": "import {x} from './lib';\nimport {y} from '@/q';\nconst cp = require('child_process');\n"
                         "app.get('/p', (req, res) => { cp.exec('ping ' + req.query.h); x(req.query.a); y(req.query.b) });\n",
                         "sub/main.tf": "module \"b\" {\n  source = \"x/y/z\"\n}\n",
                         "chart/Chart.yaml": "apiVersion: v2\nname: c\nversion: 1.0.0\n",
                         "chart/templates/a.yaml": "apiVersion: v1\nkind: Pod\nmetadata: {name: {{ .Values.a }}}\n"})
        os.makedirs(self.dir + "/sub/.terraform/modules")
        for name in PIPES:
            os.mkfifo(os.path.join(self.dir, name))
        os.symlink(os.devnull, self.dir + "/odd.conf")
        with tempfile.TemporaryDirectory() as out:
            env = {k: v for k, v in os.environ.items() if not k.startswith(("VORWATCH_", "GITHUB_", "CI_"))}
            try:
                r = subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-ci"), self.dir, "--out", out], env=dict(env, HOME=out),
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
            except subprocess.TimeoutExpired:
                self.fail("a named pipe was opened")
            text = r.stdout.decode("utf-8", "replace")
        for name in ("main.py", "main.kt", "main.ts"):
            self.assertIn(name, text)
        for name in PIPES:           # each is named, once
            self.assertEqual(1, len(re.findall(r"not checked: \w+: %s is a pipe or a device" % re.escape(self.dir + "/" + name), text)), name + "\n" + text)
        self.assertNotIn("odd.conf is a pipe", text)       # a link to /dev/null is an empty file on purpose
        self.assertEqual(1, r.returncode, text)

    def test_chart_defaults_are_in_the_extra_tier(self):
        pod = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: %s\nspec:\n  containers:\n  - name: a\n    image: x:1\n    securityContext:\n      capabilities:\n        add: [NET_RAW]\n"
        write(self.dir, {"c/Chart.yaml": "apiVersion: v2\nname: c\nversion: 1.0.0\n", "c/values.yaml": "name: web\n",
                         "c/templates/a.yaml": pod % "{{ .Values.name }}", "plain.yaml": pod % "web"})
        r = subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-k8s"), "files"], env=dict(os.environ, VORWATCH_PAR_ROOTS=self.dir),
                           stdout=subprocess.PIPE, timeout=60)
        rows = [line.split("\t") for line in r.stdout.decode().split("\n") if line.startswith("FIND")]
        chart, plain = ([x for x in rows if (os.sep + "templates") in x[3] or "/templates" in x[3]], [x for x in rows if "plain.yaml" in x[3]])
        self.assertEqual({x[4] for x in plain}, {x[4] for x in chart})          # nothing is lost
        self.assertGreater(len(plain), 5)
        for x in chart:
            self.assertEqual(x[2] == "LOW", len(x) > 7 and x[7].startswith("extra tier"), x)
        self.assertIn("MEDIUM", {x[2] for x in chart})
        self.assertFalse([x for x in plain if len(x) > 7])


if __name__ == "__main__":
    unittest.main()
