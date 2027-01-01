#!/usr/bin/env python3
"""round 13: secrets on Tracee command lines in shapes the earlier rules missed, query values in probe alerts, the text
of other tools' secret findings in CI reports, PR comments, DefectDojo and the review prompt.
Every value is made up at run time; none is printed."""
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

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
rnd = random.Random(1313)


def value(n=15):
    while True:
        v = "".join(rnd.choice(string.ascii_letters + string.digits) for _ in range(n))
        if any(c.isupper() for c in v) and any(c.islower() for c in v) and any(c.isdigit() for c in v):
            return v


def shows(secret, text):
    return any(secret[i:i + 6] in text for i in range(len(secret) - 5))


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_r13", os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def run(name, args, data=None, env=None, cwd=None):
    r = subprocess.run([sys.executable, "-I", os.path.join(BIN, name)] + args, input=data, capture_output=True,
                       timeout=300, env=dict(os.environ, **(env or {})), cwd=cwd)
    return r.stdout.decode("utf-8", "replace") + r.stderr.decode("utf-8", "replace")


COMMANDS = [
    "echo '@V@' | sudo -S ls", "printf '%s\\n' @V@ | docker login --password-stdin", "chpasswd <<< 'u:@V@'",
    "vncpasswd -f <<< @V@", "openvpn --auth-user-pass <(echo -e 'u\\n@V@')", "sqlcmd -S h -U sa -P @V@",
    "zip -P @V@ a.zip f", "7z a -p@V@ a.7z f", "unzip -P @V@ a.zip", "ssh-keygen -N @V@ -f k", "az login -u u -p @V@",
    "curl -u :@V@ x", "sqlplus scott/@V@@orcl", "sqlplus 'scott/@V@'", "gh secret set X --body @V@", "gh secret set X -b @V@",
    "app --password \"two @V@ words\"", "app --pwd @V@", "python app.py --db-pw @V@", "app --auth @V@", "app --key @V@",
    "app --private-key @V@", "npm config set //registry/:_authToken @V@", "dotnet user-secrets set Key @V@",
    "mc alias set a https://h AKEY @V@", "vault kv put secret/x value=@V@", "rclone config create r s3 secret_access_key @V@",
]


def test_tracee_command_lines():
    tracee = load("vorwatch-tracee")
    for c in COMMANDS:
        v = value()
        out = tracee.scrub(c.replace("@V@", v), 4000)
        assert not shows(v, out), "Tracee shows a secret for: " + c


def test_tracee_alert_end_to_end():
    with tempfile.TemporaryDirectory() as t:
        vals, log = [], os.path.join(t, "tracee.json")
        with open(log, "w") as f:
            for i, c in enumerate(COMMANDS):
                v = value()
                vals.append(v)
                ev = {"name": "s%d" % i, "workload": {"process": {"hostPid": {"value": 10 + i}, "thread": {"name": "sh"},
                                                                  "executable": {"path": "/bin/sh"}}},
                      "threat": {"name": "Exec %d" % i, "severity": "HIGH", "properties": {"signatureID": "TRC-%d" % i}},
                      "detectedFrom": {"data": [{"name": "argv", "strArray": {"value": ["sh", "-c", c.replace("@V@", v)]}}]}}
                f.write(json.dumps(ev) + "\n")
            # one argument that holds a space: the value must not come out after the first word
            v = value()
            vals.append(v)
            ev["detectedFrom"]["data"][0]["strArray"]["value"] = ["app", "--password", "two %s words" % v]
            ev["threat"]["properties"]["signatureID"] = "TRC-spaced"
            f.write(json.dumps(ev) + "\n")
        out = run("vorwatch-tracee", ["--alerts", log], env={"VORWATCH_DIR": t, "VORWATCH_TRACEE_MAX_ALERTS": "100"})
        assert out.count("ALERT") >= len(COMMANDS) - 2, out[:300]
        for v in vals:
            assert not shows(v, out), "a Tracee alert shows a secret"


def test_alert_scrub_and_chat_text():
    cloud = load("vorwatch-cloud")
    for c in COMMANDS + ["GET /oauth/cb?code=@V@&state=s", "GET /x?sessionid=@V@", "GET /x?jwt=@V@", "GET /x;jsessionid=@V@",
                         "GET /reset?code=@V@"]:
        v = value()
        line = "CRITICAL: probe 203.0.113.5 " + c.replace("@V@", v)
        assert not shows(v, cloud.redact_secrets(line)), "alert text keeps a secret: " + c
        assert not shows(v, cloud.redact(line)), "chat text keeps a secret: " + c


def test_long_crafted_lines_do_not_hold_up_masking():
    cloud = load("vorwatch-cloud")
    for line in ("az " * 30000, "curl " * 20000, "token" * 20000, "rclone config create a " * 5000, "gh secret set " * 7000):
        started = time.monotonic()
        cloud.redact_secrets(line)
        assert time.monotonic() - started < 8, "masking is slow on: " + line[:20]


def test_redaction_keeps_ordinary_words():
    cloud = load("vorwatch-cloud")
    for keep in ("use docker login --password-stdin instead", "the token is not checked", "set --token-file /etc/x",
                 "key material is weak", "run vorwatch send defectdojo FILE.sarif --dry-run"):
        assert cloud.redact_secrets(keep) == keep, keep


def sarif(values):
    a, b, c, d = values
    res = [
        ("generic-api-key", "generic-api-key has detected secret for file app.py: %s" % a, "app.py"),
        ("custom", "Found token value %s here" % b, "config.json"),
        ("custom2", 'env DB_PASSWORD contains "%s"' % c, ".env"),
        ("private-key", "Private key material: %s" % d, "id_rsa"),
    ]
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "gitleaks"}}, "invocations": [{"executionSuccessful": True}],
            "results": [{"ruleId": r, "level": "error", "message": {"text": m},
                         "locations": [{"physicalLocation": {"artifactLocation": {"uri": p}, "region": {"startLine": 1}}}]}
                        for r, m, p in res]}]}


def test_imported_secret_text_in_ci_reports_and_comment():
    vals = [value(), value(), value(), value(40)]
    with tempfile.TemporaryDirectory() as t:
        proj, out = os.path.join(t, "p"), os.path.join(t, "out")
        os.makedirs(proj)
        with open(os.path.join(proj, "app.py"), "w") as f:
            f.write("print(1)\n")
        ext = os.path.join(t, "ext.sarif")
        with open(ext, "w") as f:
            json.dump(sarif(vals), f)
        text = run("vorwatch-ci", [proj, "--out", out, "--fail-on", "NONE", "--with", ext], cwd=proj,
                   env={"HOME": t, "VORWATCH_DIR": os.path.join(t, "state")})
        for name in os.listdir(out):
            with open(os.path.join(out, name), encoding="utf-8", errors="replace") as f:
                text += f.read()
        text += run("vorwatch-prcomment", [ext])
        text += run("vorwatch-review", ["evidence", ext, "--out", os.path.join(t, "ev.md")], env={"VORWATCH_DIR": t})
        with open(os.path.join(t, "ev.md"), encoding="utf-8") as f:
            text += f.read()
        for n in range(1, 5):
            text += run("vorwatch-review", ["opinion", ext, "--number", str(n), "--dry-run"], env={"VORWATCH_DIR": t})
    for v in vals:
        assert not shows(v, text), "another tool's secret finding shows its value"


def test_defectdojo_upload_leaves_secret_text_out():
    send = load("vorwatch-send")
    vals = [value(), value(), value(), value(40)]
    d = sarif(vals)
    d["runs"][0]["tool"]["driver"]["name"] = "Vorwatch"
    with tempfile.TemporaryDirectory() as t:
        path = os.path.join(t, "v.sarif")
        with open(path, "w") as f:
            json.dump(d, f)
        finds, _, _ = send.read(path)
        upload = json.dumps(send.sarif_for_upload(finds))
        texts = [send.safe_text(f) for f in finds]
        dry = run("vorwatch-send", ["defectdojo", path, "--dry-run"])
        for kind in ("splunk", "elastic", "issues", "datadog"):
            dry += run("vorwatch-send", [kind, path, "--dry-run", "--min", "LOW"] if kind in ("issues", "datadog") else
                       [kind, path, "--dry-run"])
    for v in vals:
        assert not shows(v, upload), "the DefectDojo upload shows a secret"
        assert not any(shows(v, x) for x in texts), "a ticket or event shows a secret"
        assert not shows(v, dry), "a dry run shows a secret"


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print("test_r13_leaks: passed")
