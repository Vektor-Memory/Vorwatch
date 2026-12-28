#!/usr/bin/env python3
"""round 18 (part z): the items left open after round 17, each with its safe twin. Synthetic, offline.

Java: a ProcessBuilder whose program is changed after the fixed-program check. Python: command calls held under
another name through a, b = ..., or called through a function defined inside the route. Redaction: class and module
names made of hex letters are not addresses. Chat: which channels keep addresses, as the privacy page says."""
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


def gate_many(files):
    """{name: exit code} of vorwatch-ci --fail-on HIGH, one folder per file"""
    out = {}
    with tempfile.TemporaryDirectory() as d:
        env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
        env["HOME"] = d
        procs = []
        for i, (name, text) in enumerate(files):
            src = os.path.join(d, "s%d" % i)
            os.mkdir(src)
            with open(os.path.join(src, name), "w") as f:
                f.write(text)
            procs.append((i, subprocess.Popen([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), src, "--fail-on", "HIGH",
                                               "--out", os.path.join(d, "o%d" % i)], env=env, stdout=subprocess.DEVNULL,
                                              stderr=subprocess.DEVNULL)))
            if len([p for p in procs if p[1].poll() is None]) >= 4:
                procs[-4][1].wait()
        for i, p in procs:
            out[i] = p.wait(timeout=300)
    return out


J = ("import org.springframework.web.bind.annotation.*;\nimport java.util.*;\n@RestController\npublic class A {\n@GetMapping(\"/a\")\n"
     "public String a(@RequestParam String q) throws Exception {\n%s\nreturn \"\";\n}\n}\n")
PY = ("import os, subprocess, shlex\nimport subprocess as sp\nfrom flask import Flask, request\napp = Flask(__name__)\n"
      "@app.route('/p')\ndef p():\n%s\n    return ''\n")

JAVA_HOLES = [
    'ProcessBuilder pb = new ProcessBuilder("ping", q); pb.command().add(0, q); pb.start();',
    'ProcessBuilder pb = new ProcessBuilder("ping", q); pb.command().set(0, q); pb.start();',
    'ProcessBuilder pb = new ProcessBuilder("ping", q); List<String> c = pb.command(); c.add(0, q); pb.start();',
    'ProcessBuilder pb = new ProcessBuilder("ping", q); pb.command().clear(); pb.command().add(q); pb.start();',
    'ProcessBuilder pb = new ProcessBuilder("ping", q); pb.command().clear(); Collections.addAll(pb.command(), q, "x"); pb.start();',
    'ProcessBuilder pb = new ProcessBuilder("ping", q); pb.command().addAll(0, List.of(q)); pb.start();',
    'ProcessBuilder pb = new ProcessBuilder("ping", "-c1"); List<String> l = new ArrayList<>(); l.add(q); pb.command(l); pb.start();',
    'List<String> l = new ArrayList<>(List.of("ping", q)); ProcessBuilder pb = new ProcessBuilder(l); l.set(0, q); pb.start();',
    'ProcessBuilder pb = new ProcessBuilder("sh", "-c", "ping").redirectErrorStream(true); pb.command().add(q); pb.start();',
]
JAVA_SAFE = [
    'ProcessBuilder pb = new ProcessBuilder("ping", q); pb.start();',
    'ProcessBuilder pb = new ProcessBuilder("ping"); pb.command().add(q); pb.start();',
    'ProcessBuilder pb = new ProcessBuilder("ping", q); Collections.addAll(pb.command(), q); pb.start();',
    'List<String> l = new ArrayList<>(List.of("ping")); l.add(q); new ProcessBuilder(l).start();',
    'ProcessBuilder pb = new ProcessBuilder(); pb.command("ping", q); pb.start();',
    'ProcessBuilder pb = new ProcessBuilder("ping", "-c", "1", q).redirectErrorStream(true); pb.start();',
]
PY_HOLES = [
    "    a, b = os.system, 1\n    a(request.args['c'])",
    "    (a, b) = (os.system, os.popen)\n    b(request.args['c'])",
    "    [a] = [os.system]\n    a(request.args['c'])",
    "    def inner(x):\n        r = os.system\n        r(x)\n    inner(request.args['c'])",
    "    def inner(x):\n        os.system(x)\n    inner(request.args['c'])",
    "    def inner(x):\n        from os import system as s\n        s(x)\n    inner(request.args['c'])",
    "    def inner(x):\n        return os.popen(x).read()\n    return inner(request.args['c'])",
    "    run = sp.check_output\n    run(request.args['c'], shell=True)",
    "    run = subprocess.run\n    run(request.args['c'], shell=True)",
]
PY_SAFE = [
    "    a, b = os.system, 1\n    a('uptime')",
    "    a, b = request.args['c'], 'uptime'\n    os.system(b)",
    "    run = sp.check_output\n    run(['ping', request.args['c']])",
    "    def clean(x):\n        return shlex.quote(x)\n    os.system('ping ' + clean(request.args['c']))",
    "    def inner(x):\n        subprocess.run(['ping', x])\n    inner(request.args['c'])",
    "    def inner(x):\n        return len(x)\n    n = inner(request.args['c'])\n    os.system('echo %d' % n)",
    "    def inner(x):\n        r = os.system\n        r('uptime')\n    inner(request.args['c'])",
]


class Gate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        files = [("A.java", J % b) for b in JAVA_HOLES + JAVA_SAFE] + [("a.py", PY % b) for b in PY_HOLES + PY_SAFE]
        codes = gate_many(files)
        cls.codes = [codes[i] for i in range(len(files))]

    def check(self, start, bodies, want):
        for n, body in enumerate(bodies):
            with self.subTest(body=body):
                self.assertEqual(self.codes[start + n], want, body)

    def test_java_program_changed_after_check_fails(self):
        self.check(0, JAVA_HOLES, 1)

    def test_java_fixed_program_with_user_argument_passes(self):
        self.check(len(JAVA_HOLES), JAVA_SAFE, 0)

    def test_python_alias_by_tuple_or_inner_function_fails(self):
        self.check(len(JAVA_HOLES) + len(JAVA_SAFE), PY_HOLES, 1)

    def test_python_safe_twins_pass(self):
        self.check(len(JAVA_HOLES) + len(JAVA_SAFE) + len(PY_HOLES), PY_SAFE, 0)


class HexNames(unittest.TestCase):
    def test_names_kept_addresses_redacted(self):
        vwc = load("vorwatch-cloud")
        for name in ("class Cafe::Face is unsafe", "Face::dead in a.rb", "C::D", "a::b", "Add::Bad::Feed", "std::vector"):
            self.assertEqual(vwc.redact(name), name)
        for text, addr in (("log: dead::beef failed", "dead::beef"), ("from 2001:db8::1", "2001:db8::1"), ("ffff::", "ffff::"),
                           ("client:2001:DB8::Ab x", "2001:DB8::Ab"), ("fe80::1%eth0", "fe80::1%eth0"), ("::1", "::1")):
            got = vwc.redact(text)
            self.assertNotIn(addr, got)
            self.assertIn("[ip]", got)


class Sink(BaseHTTPRequestHandler):
    got = []

    def do_POST(self):
        Sink.got.append((self.path, self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"ok":true}')

    def log_message(self, *a):
        pass


class Channels(unittest.TestCase):
    """docs/CLOUD-AND-PRIVACY.md: Slack, Telegram and the second webhook send alert text (secrets out, addresses kept
    so that they can be blocked); the chat channels listed as "Redacted alert text" take addresses, paths and e-mail out"""

    def test_what_each_channel_sends(self):
        srv = HTTPServer(("127.0.0.1", 0), Sink)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        u = "http://127.0.0.1:%d" % srv.server_port
        alert = "CRITICAL: High request volume from 203.0.113.7 and 2001:db8::7 hit /var/www/app/x.php, mail a@example.com, password=hunter2hunter2\n"
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "cloud.conf"), "w") as f:
                f.write("".join("VORWATCH_CLOUD_%s=on\n" % c for c in ("SLACK", "TELEGRAM", "ALERT_WEBHOOK", "DISCORD", "MATTERMOST")))
            env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
            env.update(HOME=d, VORWATCH_DIR=os.path.join(d, "v"), VORWATCH_CLOUD_CONF=os.path.join(d, "cloud.conf"),
                       VORWATCH_CONFIG=os.path.join(d, "none"), VORWATCH_RETRY_WAITS="",
                       VORWATCH_SLACK_WEBHOOK_URL=u + "/slack", VORWATCH_TELEGRAM_BOT_TOKEN="1:a", VORWATCH_TELEGRAM_CHAT_ID="1",
                       VORWATCH_TELEGRAM_API_BASE=u, VORWATCH_ALERT_WEBHOOK_URL=u + "/hook",
                       VORWATCH_DISCORD_WEBHOOK_URL=u + "/discord", VORWATCH_MATTERMOST_WEBHOOK_URL=u + "/mm")
            for b in ("vorwatch-notify", "vorwatch-notify-chat"):
                subprocess.run([sys.executable, "-I", os.path.join(BIN, b)], input=alert, env=env, text=True,
                               capture_output=True, timeout=60)
        srv.shutdown()
        srv.server_close()
        got = dict((p.split("/")[1].split("1:a")[0] or "telegram", b) for p, b in Sink.got)
        for kept in ("slack", "bot", "hook"):
            self.assertIn("2001:db8::7", got[kept])
            self.assertNotIn("hunter2", got[kept])
        for red in ("discord", "mm"):
            for raw in ("203.0.113.7", "2001:db8::7", "/var/www", "a@example.com", "hunter2"):
                self.assertNotIn(raw, got[red])
        with open(os.path.join(ROOT, "docs", "CLOUD-AND-PRIVACY.md"), encoding="utf-8") as f:
            doc = f.read()
        self.assertIn("| `slack` | hooks.slack.com | Alert text with secrets taken out", doc)


if __name__ == "__main__":
    unittest.main()
