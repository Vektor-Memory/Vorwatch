#!/usr/bin/env python3
"""round 10: a limit that scanned content can reach on purpose must never hide a finding in silence. Each case below
passed the gate, or said nothing, on 71a065e. Made-up values only, built at run time."""
import base64
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")
KEY = "AK" + "IA" + "Z" * 4 + "Q" * 4 + "R" * 4 + "T" * 4      # key-shaped only at run time


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_r10", os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def repo(files):
    folder = tempfile.mkdtemp()
    for rel, data in files.items():
        path = os.path.join(folder, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())
    subprocess.run("git init -q && git add -A && git -c user.email=t@t -c user.name=t commit -qm c", shell=True,
                   cwd=folder, check=True)
    return folder


def ci(folder, *more):
    home = tempfile.mkdtemp()
    r = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), folder, "--out", os.path.join(home, "o")]
                       + list(more), capture_output=True, text=True, timeout=600, env=dict(os.environ, HOME=home), cwd=home)
    with open(os.path.join(home, "o", "vorwatch-triage.json"), encoding="utf-8") as f:
        triage = json.load(f)
    return r, triage, home


def hits(triage, name, word):
    return [f for f in triage["findings"] if os.path.basename(f["path"]) == name and word in f["what"]]


FORGED = "Dec 26 09:%02d:%02d host sshd[7]: Accepted password for bob from 198.51.%d.%d port 1 ssh2\n"


def forged_flood(n):
    """n sign-ins after five failures each, which any local account can write with logger"""
    out = []
    for i in range(n):
        a, b = i // 250, i % 250 + 1
        out += ["Dec 26 09:00:00 host sshd[7]: Failed password for bob from 198.51.%d.%d port 1 ssh2\n" % (a, b)] * 5
        out.append(FORGED % (i // 60 % 60, i % 60, a, b))
    return "".join(out)


ACCOUNT = ("Dec 26 08:59:00 host useradd[50]: new user: name=sneaky, UID=1001\n"
           "Dec 26 08:59:01 host gpasswd[51]: user sneaky added by root to group sudo\n")


class Bounds(unittest.TestCase):
    def test_forged_sign_ins_do_not_push_out_an_account_change(self):
        audit = load("vorwatch-hostaudit")
        root = tempfile.mkdtemp()
        os.makedirs(os.path.join(root, "var", "log"))
        with open(os.path.join(root, "var", "log", "auth.log"), "w") as f:
            f.write(ACCOUNT + forged_flood(2100))
        found = audit.logs(root)
        self.assertTrue([x for x in found if "new account created: sneaky" in x])
        self.assertTrue([x for x in found if "administrator group" in x])
        self.assertTrue([x for x in found if "100 more sign-in or account events not listed" in x])

    @unittest.skipIf(os.name == "nt", "runs the shell functions of a Linux server tool")
    def test_account_change_comes_before_forged_sign_ins_in_the_alert(self):
        t = tempfile.mkdtemp()
        os.makedirs(t + "/root/var/log")
        os.makedirs(t + "/d")
        with open(t + "/root/var/log/auth.log", "w") as f:
            f.write(ACCOUNT + forged_flood(60))
        env = dict(os.environ, HOME=t, VORWATCH_DIR=t + "/d", VORWATCH_CONFIG=t + "/none", VORWATCH_SYS_ROOT=t + "/root",
                   VORWATCH_RULES=t + "/none")
        load_sh = 'set -u; eval "$(sed \'/^case "${1:-help}" in$/,$d\' "$0")"; set +u; '
        stubs = 'alert() { echo "ALERT: $*"; }; sudo() { [ "$1" = -n ] && shift; "$@"; }\n'
        r = subprocess.run(["bash", "-c", load_sh + stubs + "check_host_logs", os.path.join(BIN, "vorwatch")],
                           capture_output=True, text=True, env=env, timeout=120)
        first = [l for l in r.stdout.splitlines() if l.startswith("ALERT")]
        self.assertTrue(first and "new account created: sneaky" in first[0] and "administrator group" in first[0], first)

    def test_key_on_a_long_line_is_found(self):
        folder = repo({"src/app.js": "var a='" + "x" * 5000 + "';var k='%s';\n" % KEY})
        r, triage, _ = ci(folder)
        self.assertTrue(hits(triage, "app.js", "AWS access key"), r.stdout)
        self.assertEqual(r.returncode, 1, r.stdout)

    def test_one_nul_byte_does_not_hide_a_key(self):
        for name in ("deploy/credentials", "keys.csv"):
            folder = repo({name: "[default]\n\0\naws_access_key_id = %s\n" % KEY})
            r, triage, _ = ci(folder)
            self.assertTrue(hits(triage, os.path.basename(name), "AWS access key"), name + r.stdout)
            self.assertEqual(r.returncode, 1, r.stdout)

    def test_new_finding_past_100_old_ones_fails_a_baseline_gate(self):
        body = "from flask import request\n" + "".join("def g%d():\n    eval(request.args['x'])\n" % i for i in range(105))
        folder = repo({"a_old.py": body})
        work = tempfile.mkdtemp()
        base = os.path.join(work, "base.json")
        ci(folder, "--write-baseline", base, "--allow-incomplete")
        self.assertTrue(os.path.isfile(base))
        with open(os.path.join(folder, "z_new.py"), "w") as f:
            f.write("from flask import request\ndef h():\n    eval(request.args['y'])\n")
        r, triage, _ = ci(folder, "--baseline", base)
        self.assertTrue([f for f in triage["findings"] if f["path"].endswith("z_new.py")], r.stdout)
        self.assertEqual(r.returncode, 1, r.stdout)

    def test_cut_log_is_said(self):
        audit = load("vorwatch-hostaudit")
        root = tempfile.mkdtemp()
        os.makedirs(os.path.join(root, "var", "log"))
        with open(os.path.join(root, "var", "log", "auth.log"), "w") as f:
            f.write("Dec 26 09:00:01 host sshd[100]: Accepted password for root from 203.0.113.9 port 50000 ssh2\n")
            f.write("Dec 26 09:00:02 host noise[200]: padding padding padding padding\n" * 200)
        audit.LOGS_TAIL = 4096
        found = audit.logs(root)
        self.assertFalse([x for x in found if "root signed in" in x])
        self.assertTrue([x for x in found if "auth.log is larger than" in x and "may have been missed" in x], found)
        audit.LOGS_TAIL = 1 << 30
        found = audit.logs(root)
        self.assertTrue([x for x in found if "root signed in" in x], found)
        self.assertFalse([x for x in found if "is larger than" in x], found)

    def test_js_table_too_large_is_said(self):
        jsflow = load("vorwatch-jsflow")

        def table(n):
            fns = "".join("function h%02d(x){ return String(x).length + %d; }\n" % (i, i) for i in range(n - 1))
            fns += "function hbad(x){ cp.exec(x); }\n"
            t = "const T = {" + ", ".join("k%02d: h%02d" % (i, i) for i in range(n - 1)) + ", kbad: hbad};\n"
            return ("const cp = require('child_process');\nconst express = require('express');\nconst app = express();\n"
                    + fns + t + "app.get('/x', (req, res) => { T[req.query.k](req.query.c); });\n")
        rules = [r for r, _, _ in jsflow.check_file("server.js", table(13))]
        self.assertIn("injection", rules)
        rules = [r for r, _, _ in jsflow.check_file("server.js", table(jsflow.MAX_DISPATCH + 6))]
        self.assertIn("partial", rules)

    def test_python_table_too_large_stops_the_gate(self):
        def app(n):
            s = "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n"
            s += "".join("def h%02d(x):\n    return len(x) + %d\n" % (i, i) for i in range(n - 1))
            s += "def hbad(x):\n    os.system(x)\n"
            s += "T = {" + ", ".join("'k%02d': h%02d" % (i, i) for i in range(n - 1)) + ", 'kbad': hbad}\n"
            return s + "@app.route('/x')\ndef view():\n    return T[request.args['k']](request.args['c'])\n"
        r, triage, _ = ci(repo({"app.py": app(13)}))
        self.assertTrue(hits(triage, "app.py", "command"), r.stdout)
        r, triage, _ = ci(repo({"app.py": app(70)}))
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertTrue([n for n in triage["not_checked"] if "partly followed" in n], triage["not_checked"])

    def test_call_into_too_many_files_stops_the_gate(self):
        files, imps, calls = {}, [], []
        for i in range(45):
            files["lib/m%02d.js" % i] = ("export function run%d(x){ return String(x).length; }\n" % i if i < 44 else
                                         "const cp = require('child_process');\nexport function run%d(x){ cp.exec(x); }\n" % i)
            imps.append("import { run%d } from './lib/m%02d.js';" % (i, i))
            calls.append("  run%d(req.query.c);" % i)
        files["server.js"] = ("\n".join(imps) + "\nimport express from 'express';\nconst app = express();\n"
                              "app.get('/x', (req, res) => {\n" + "\n".join(calls) + "\n});\n")
        r, triage, _ = ci(repo(files))
        self.assertEqual(r.returncode, 3, r.stdout)

    def test_java_package_depth_is_read(self):
        deep = "src/main/java/com/acme/shop/web/api/v1/"
        r, triage, _ = ci(repo({deep + "Hello.java": "package com.acme.shop.web.api.v1;\npublic class Hello {}\n",
                                deep + "Conf.java": 'class Conf { String k = "%s"; }\n' % KEY}))
        self.assertTrue(hits(triage, "Conf.java", "AWS access key"), r.stdout)
        self.assertFalse([n for n in triage["not_checked"] if "levels down" in n], triage["not_checked"])

    def test_one_line_json_manifest_is_read(self):
        pod = {"metadata": {"name": "bad"}, "kind": "Pod", "apiVersion": "v1",
               "spec": {"containers": [{"name": "c", "image": "nginx:1.25", "securityContext": {"privileged": True}}]}}
        r, triage, _ = ci(repo({"deploy/pod.json": json.dumps(pod)}))
        self.assertTrue([f for f in triage["findings"] if f["path"].endswith("pod.json") and "rivileg" in f["what"]], r.stdout)

    def test_encoded_key_after_many_hashes(self):
        deps = {"p%d" % i: {"integrity": "sha512-" + base64.b64encode(hashlib.sha512(str(i).encode()).digest()).decode()}
                for i in range(2100)}
        deps["zz"] = {"token": base64.b64encode(("aws_access_key_id=" + KEY).encode()).decode()}
        r, triage, _ = ci(repo({"deps.json": json.dumps({"dependencies": deps}, indent=1)}))
        self.assertTrue([f for f in triage["findings"] if f["path"].endswith("deps.json")], r.stdout)
        self.assertEqual(r.returncode, 1, r.stdout)

    def test_gitlab_reports_say_incomplete(self):
        pad = ("# " + "padding text " * 6 + "\n") * 13000
        r, _, home = ci(repo({"app.py": pad + "x = 1\n"}))
        self.assertEqual(r.returncode, 3, r.stdout)
        with open(os.path.join(home, "o", "gl-secret-detection-report.json"), encoding="utf-8") as f:
            scan = json.load(f)["scan"]
        self.assertEqual(scan["status"], "failure")
        self.assertTrue([m for m in scan["messages"] if m["value"].startswith("not checked: ")], scan)


if __name__ == "__main__":
    unittest.main()
