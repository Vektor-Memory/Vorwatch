#!/usr/bin/env python3
"""round 14: secret leaks on output paths that round 13 did not try.

1. alert lines (alerts.log) holding a command line in a shape only vorwatch-tracee masked (htpasswd -b, openssl -k,
   aws configure set, ldapsearch -w, smbclient -U user%PW, SSHPASS=, https://TOKEN@host) reached the report, the web
   page, the JSON report, export, syslog, the evidence bundle and the webhooks unmasked.
2. a query value in another tool's SARIF uri (a DAST tool's location is a URL) was masked in vorwatch.sarif but not in
   vorwatch-triage.json, the GitLab reports or the printed list.
3. the "calls not followed:" line printed a token-shaped function or folder name that every finding's path hides.
4. a copied C header whose version text is a token: the "changed or unreleased copy" line quoted it.
Every value is made up at run time; none is printed.
"""
import importlib.machinery
import importlib.util
import json
import os
import random
import string
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
BASH = r"C:\Program Files\Git\bin\bash.exe" if os.name == "nt" else "bash"   # Windows "bash" is the WSL launcher
rnd = random.Random(1414)
NET = {"http_proxy": "http://127.0.0.1:9", "https_proxy": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9",
       "HTTPS_PROXY": "http://127.0.0.1:9", "no_proxy": "localhost,127.0.0.1"}


def value(n=15):
    while True:
        v = "".join(rnd.choice(string.ascii_letters + string.digits) for _ in range(n))
        if any(c.isupper() for c in v) and any(c.islower() for c in v) and any(c.isdigit() for c in v):
            return v


def shows(secret, text):
    return any(secret[i:i + 6] in text for i in range(len(secret) - 5))


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_r14", os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def run(cmd, env=None, cwd=None, data=None):
    r = subprocess.run(cmd, capture_output=True, timeout=600, env=dict(os.environ, **NET, **(env or {})), cwd=cwd,
                       input=data)
    return r.stdout.decode("utf-8", "replace") + r.stderr.decode("utf-8", "replace")


SHAPES = ["htpasswd -b f user @V@", "htpasswd -bB -C 10 /etc/nginx/.htpasswd admin @V@", "openssl enc -aes256 -k @V@ -in f",
          "aws configure set aws_secret_access_key @V@", "ldapsearch -x -D cn=a -w @V@", "ldapsearch -y /f -w '@V@'",
          "smbclient //h/s -U user%@V@", "SSHPASS=@V@ sshpass -e ssh h", "DEPLOY_PASS=@V@ ./run.sh",
          "git clone https://@V@@github.com/o/r"]


def test_shared_masking_takes_tool_shapes():
    vwc = load("vorwatch-cloud")
    vwg = load("vorwatch-gcommon")
    for shape in SHAPES:
        v = value()
        line = "new process: " + shape.replace("@V@", v)
        for fn in (vwc.redact_secrets, vwc.redact, vwg.redact):
            assert not shows(v, fn(line)), "a command-line secret shape is not masked"


def test_masking_does_not_stall():
    vwc = load("vorwatch-cloud")
    for line in ("htpasswd -" + "b" * 400000, "aws configure set " + "key" * 130000):
        began = time.monotonic()
        vwc.redact_secrets(line)
        assert time.monotonic() - began < 20, "a crafted line holds up the masking"


def test_masking_keeps_ordinary_text():
    vwc = load("vorwatch-cloud")
    for keep in ("git clone https://github.com/o/r", "ssh://git@github.com/o/r", "https://alice@example.com/x",
                 "openssl enc -aes256 -in f", "ldapsearch -x -W", "smbclient -L h -N", "htpasswd -c f user",
                 "aws configure set region eu-west-1", "https://build2024runner@ci/x", "export SSHPASS"):
        assert vwc.redact_secrets(keep) == keep, keep


def test_report_html_export_bundle_mask_alert_lines():
    vals = [value() for _ in SHAPES]
    with tempfile.TemporaryDirectory() as t:
        d = os.path.join(t, "d")
        os.makedirs(d)
        with open(os.path.join(d, "alerts.log"), "w") as f:
            for shape, v in zip(SHAPES, vals):
                f.write("[2026-12-27 10:00:00 UTC] ALERT: new process: %s\n" % shape.replace("@V@", v))
        env = {"VORWATCH_DIR": d, "HOME": t}
        text = run([BASH, os.path.join(BIN, "vorwatch"), "report"], env=env, cwd=t)
        text += run([BASH, os.path.join(BIN, "vorwatch"), "report", "--json"], env=env, cwd=t)
        run([BASH, os.path.join(BIN, "vorwatch"), "html", os.path.join(t, "r.html")], env=env, cwd=t)
        with open(os.path.join(t, "r.html"), encoding="utf-8") as f:
            text += f.read()
        text += run([sys.executable, "-I", os.path.join(BIN, "vorwatch-export"), "json", os.path.join(d, "alerts.log")],
                    env=env, cwd=t, data=b"")
    assert "htpasswd" in text, "the report did not read the alerts"
    for v in vals:
        assert not shows(v, text), "an alert line's secret shows in the report, web page or export"


def test_sarif_uri_query_value_is_masked_everywhere():
    v = value()
    with tempfile.TemporaryDirectory() as t:
        proj, out = os.path.join(t, "p"), os.path.join(t, "out")
        os.makedirs(proj)
        with open(os.path.join(proj, "app.py"), "w") as f:
            f.write("print(1)\n")
        ext = os.path.join(t, "zap.sarif")
        res = [{"ruleId": "10202", "level": "warning", "message": {"text": "Absence of Anti-CSRF Tokens"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "https://app.test/login?access_token=" + v},
                                                    "region": {"startLine": 1}}}]}]
        with open(ext, "w") as f:
            json.dump({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "ZAP"}}, "results": res}]}, f)
        text = run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), proj, "--out", out, "--fail-on", "NONE",
                    "--with", ext], env={"HOME": t, "VORWATCH_DIR": os.path.join(t, "state")}, cwd=proj)
        for name in os.listdir(out):
            with open(os.path.join(out, name), encoding="utf-8", errors="replace") as f:
                text += f.read()
    assert "app.test/login" in text, "the imported result is not in the reports"
    assert not shows(v, text), "a query value in another tool's uri shows in a report"


def test_not_followed_line_hides_token_shaped_names():
    fn = "sk_" + "live_" + value(24)
    folder = "gh" + "p_" + value(36)
    with tempfile.TemporaryDirectory() as t:
        proj, out = os.path.join(t, "p"), os.path.join(t, "out")
        os.makedirs(os.path.join(proj, folder))
        names = ["step%d" % i for i in range(1, 6)] + [fn] + ["step%d" % i for i in range(7, 10)]
        lines = ["from flask import Flask, request", "import os", "app = Flask(__name__)"]
        for a, b in zip(names, names[1:]):
            lines.append("def %s(x):\n    return %s(x)\n" % (a, b))
        lines.append("def %s(x):\n    os.system('ls ' + x)\n" % names[-1])
        lines.append("@app.route('/r')\ndef r():\n    return step1(request.args.get('q'))\n")
        lines.append("@app.route('/s')\ndef s():\n    os.system('ls ' + request.args.get('q'))  # vorwatch:ignore made up\n")
        with open(os.path.join(proj, folder, "app.py"), "w") as f:
            f.write("\n".join(lines))
        text = run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), proj, "--out", out, "--fail-on", "NONE"],
                   env={"HOME": t, "VORWATCH_DIR": os.path.join(t, "state"), "VORWATCH_IGNORE_COMMENTS": "true"}, cwd=proj)
        saved = {}
        for name in os.listdir(out):
            with open(os.path.join(out, name), encoding="utf-8", errors="replace") as f:
                saved[name] = f.read()
        text += "".join(saved.values())
    for name in ("vorwatch-triage.json", "vorwatch.sarif"):
        assert "calls not followed" in saved[name], "the line this test is about is not in " + name
        assert ("ignored: " if name.endswith("json") else "suppressions") in saved[name], "no ignored finding in " + name
    assert "calls not followed" in text, "the line this test is about was not printed"
    assert not shows(fn[8:], text), "a token-shaped function name shows"
    assert not shows(folder[4:], text), "a token-shaped folder name shows"


def test_copied_header_does_not_quote_a_token():
    copied = load("vorwatch-copied")
    for v in ("gh" + "p_" + value(36), "token=" + value(), "sk_" + "live_" + value(24)):
        got = copied.read_copy("zlib.h", '#define ZLIB_VERSION "%s"\n' % v[:40])
        assert isinstance(got, str) and not shows(v[:40], got), "a header's token-shaped version is quoted"
    assert "1.2.11.1-motley" in copied.read_copy("zlib.h", '#define ZLIB_VERSION "1.2.11.1-motley"\n')
    assert copied.read_copy("zlib.h", '#define ZLIB_VERSION "1.3.0-DEV"\n')[2] == "1.3.0"


def test_decision_detail_is_masked_before_it_is_saved():
    v = value()
    with tempfile.TemporaryDirectory() as t:
        path = os.path.join(t, "decisions.json")
        out = run([sys.executable, "-I", os.path.join(BIN, "vorwatch-triage"), "decide", "CVE-2021-23337", "npm:lodash",
                   "not_affected", "--justification", "code_not_reachable", "--detail", "behind the proxy, token=" + v,
                   "--decisions", path], env={"HOME": t, "VORWATCH_DIR": t})
        doc = {"@context": "https://openvex.dev/ns/v0.2.0", "statements": [
            {"vulnerability": {"name": "CVE-2020-8203"}, "products": [{"@id": "pkg:npm/lodash@4.17.15"}],
             "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path",
             "impact_statement": "the WAF key is password=" + v}]}
        vex = os.path.join(t, "in.openvex.json")
        with open(vex, "w") as f:
            json.dump(doc, f)
        out += run([sys.executable, "-I", os.path.join(BIN, "vorwatch-triage"), "import-vex", vex, "--decisions", path],
                   env={"HOME": t, "VORWATCH_DIR": t})
        with open(path, encoding="utf-8") as f:
            saved = f.read()
    assert saved.count('"detail"') >= 2, out
    assert not shows(v, saved), "a decision's detail is saved with a secret in it"


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print("test_r14_leaks: passed")
