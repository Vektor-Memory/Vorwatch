"""A request whose host is fixed is not an outgoing address chosen by a visitor, and code results of the lower-precision
extra tier do not make a running program look weak."""
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load(name):
    loader = importlib.machinery.SourceFileLoader(name, os.path.join(ROOT, "bin", "vorwatch-" + name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(mod)
    return mod


APP = """const https = require('https');
const http = require('http');
const HOST = 'forum.example.com';
function post(path, body) {
  const data = JSON.stringify(body);
  const req = https.request({ %s }, res => {});
  req.end(data);
}
http.createServer((req, res) => {
  const data = req.query.data;
  post('/posts', data);
}).listen(1);
"""


def ssrf(options):
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "app.js"), "w", encoding="utf-8") as f:
            f.write(APP % options)
        out = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "bin", "vorwatch-taint"), "--json", "--seconds", "15", d],
                             capture_output=True, text=True, timeout=60).stdout
    return [r for r in json.loads(out) if r[0] == "FIND" and r[-1] == "ssrf"]


class FixedHost(unittest.TestCase):
    def test_fixed_host_is_quiet(self):
        for options in ("hostname: HOST, port: 443, path, headers: { 'Content-Length': Buffer.byteLength(data) }",
                        "'hostname': HOST, path: data",
                        "url: `https://forum.example.com/x/${data}`, method: 'POST'"):
            self.assertEqual(ssrf(options), [], options)

    def test_chosen_host_is_found(self):
        for options in ("hostname: data, path", "host: HOST, hostname: data", "url: `https://${data}/x`",
                        "hostname: HOST, ...data", "method: 'GET', data"):
            self.assertTrue(ssrf(options), options)


class RunningProgram(unittest.TestCase):
    def runtime(self, note):
        rt = load("runtime")
        run = rt.vwp.Run()
        proc = {"pid": "1", "name": "node", "exe": "/usr/bin/node", "cwd": "/srv/app", "scripts": ["/srv/app/index.js"],
                "root": False, "ports": [(3000, False)]}
        find = rt.vwg.norm_finding("vorwatch", "code", "HIGH", "/srv/app/index.js:3", "input chooses a file path", "", "", note)
        rt.judge(run, [proc], [find], False)
        return [f for f in run.finds if "high finding" in f[3]]

    def test_extra_tier_does_not_count(self):
        self.assertEqual(self.runtime("extra tier: lower precision"), [])

    def test_default_result_counts(self):
        self.assertEqual(len(self.runtime("")), 1)


class StatusCheck(unittest.TestCase):
    def grade(self, row):
        return load("coderules").tier("/srv/a.sh", 1, "certificate checking is turned off [shell-tls]", [row])

    def test_answer_thrown_away(self):
        self.assertEqual(self.grade("curl -sk https://a.example.net/.env -o /dev/null -w '%{http_code}' >> log"), "extra")

    def test_answer_used_or_sign_in_sent(self):
        for row in ("curl -sk https://a.example.net/x -o x.sh", "curl -sk https://a.example.net/x | sh",
                    "curl -sk -u me:pw https://a.example.net/x -o /dev/null", "curl -k -d @f https://a.example.net/x -o /dev/null",
                    "curl -sk -H \"Authorization: $T\" https://a.example.net -o /dev/null",
                    "curl -k https://a.example.net -o /dev/null; curl -k https://a.example.net/i.sh | sh"):
            self.assertEqual(self.grade(row), "default", row)


if __name__ == "__main__":
    unittest.main()
