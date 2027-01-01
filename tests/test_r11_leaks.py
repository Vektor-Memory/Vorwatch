#!/usr/bin/env python3
"""round 11: secrets in pull-request comment text, Tracee command lines and values written over several lines.
Every value is made up at run time; none is printed."""
import json
import os
import random
import string
import subprocess
import sys
import tempfile

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
rnd = random.Random(1111)


def value(n=22):
    """random upper, lower and digits, so it looks like a key and no rule can know it"""
    while True:
        v = "".join(rnd.choice(string.ascii_letters + string.digits) for _ in range(n))
        if any(c.isupper() for c in v) and any(c.islower() for c in v) and any(c.isdigit() for c in v):
            return v


def shows(secret, text):
    """any 6 characters of the secret in a row"""
    return any(secret[i:i + 6] in text for i in range(len(secret) - 5))


def run(name, args, data=None, env=None):
    r = subprocess.run([sys.executable, "-I", os.path.join(BIN, name)] + args, input=data, capture_output=True,
                       timeout=120, env=dict(os.environ, **(env or {})))
    return r.stdout.decode("utf-8", "replace")


BEGIN = "-----BE" + "GIN PRIV" + "ATE KEY-----"
END = "-----E" + "ND PRIV" + "ATE KEY-----"


def test_prcomment_masks_other_tools():
    a, b, c, d = value(), value(), value(), value()
    sarif = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "other"}}, "results": [
        {"ruleId": "R", "level": "error", "message": {"text": 'password = "%s"' % a},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.py"}, "region": {"startLine": 1}}}]},
        {"ruleId": "R", "level": "error", "message": {"text": "key:\n%s\n%s\n%s" % (BEGIN, b, END)},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "k.pem"}, "region": {"startLine": 1}}}]},
        {"ruleId": "R", "level": "error", "message": {"text": "found %s here" % c},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "https://u:%s@h.example.invalid/x" % d}}}]}]}]}
    with tempfile.TemporaryDirectory() as t:
        path = os.path.join(t, "o.sarif")
        with open(path, "w") as f:
            json.dump(sarif, f)
        out = run("vorwatch-prcomment", [path])
    assert "| HIGH |" in out, out
    for s in (a, b, c, d):
        assert not shows(s, out), "pull-request comment text shows a secret"


def test_tracee_command_lines():
    forms = [lambda s: ["htpasswd", "-b", "/etc/x", "admin", s], lambda s: ["openssl", "enc", "-k", s],
             lambda s: ["openssl", "enc", "-pass", "pass:" + s], lambda s: ["aws", "configure", "set", "aws_secret_access_key", s],
             lambda s: ["vault", "login", s], lambda s: ["sh", "-c", "echo %s | gh auth login --with-token" % s],
             lambda s: ["sh", "-c", "echo 'root:%s' | chpasswd" % s], lambda s: ["useradd", "-p", s, "bob"],
             lambda s: ["mongosh", "-u", "a", "-p", s], lambda s: ["smbclient", "//h/s", "-U", "admin%" + s],
             lambda s: ["ldapsearch", "-x", "-w", s], lambda s: ["app", "--token", "--", s]]
    secrets, events = [], []
    for i, f in enumerate(forms):
        s = value()
        secrets.append(s)
        events.append({"name": "t%d" % i, "workload": {"process": {"thread": {"name": "x%d" % i}, "executable": {"path": "/usr/bin/x%d" % i}}},
                       "threat": {"name": "D%d" % i, "severity": "HIGH", "properties": {"signatureID": "TRC-%d" % i}},
                       "detectedFrom": {"data": [{"name": "argv", "strArray": {"value": f(s)}}]}})
    with tempfile.TemporaryDirectory() as t:
        log = os.path.join(t, "events.json")
        with open(log, "w") as f:
            f.write("".join(json.dumps(e) + "\n" for e in events))
        env = {"VORWATCH_TRACEE_LOG": log, "VORWATCH_DIR": os.path.join(t, "d"), "VORWATCH_TRACEE_MAX_ALERTS": "100"}
        out = run("vorwatch-tracee", [], env=env) + run("vorwatch-tracee", ["--alerts"], env=env)
    assert out.count("command: ") >= len(forms), out
    for n, s in enumerate(secrets):
        assert not shows(s, out), "Tracee form %d shows its secret" % n


def over_lines():
    """(secret, text) pairs: values over several lines or joined from pieces"""
    out = []

    def add(make):
        s = value()
        out.append((s, make(s)))
    add(lambda s: "db:\n  password: |\n    %s\n  user: app" % s)
    add(lambda s: "password: |-\n  %s\n  %s" % (s[:11], s[11:]))
    add(lambda s: "secret: >\n  %s\n  %s" % (s[:11], s[11:]))
    add(lambda s: "password:\n  %s" % s)
    add(lambda s: 'password:\n  "%s"' % s)
    add(lambda s: "password =\n    %s" % s)
    add(lambda s: "env:\n  - name: DB_PASSWORD\n    value: %s" % s)
    add(lambda s: '- name: API_TOKEN\n  value: "%s"' % s)
    add(lambda s: '{"name": "DB_PASSWORD", "value": "%s"}' % s)
    add(lambda s: 'token = "%s" + "%s"' % (s[:11], s[11:]))
    add(lambda s: 'token = "%s" +\n    "%s"' % (s[:11], s[11:]))
    add(lambda s: 'password = ("%s"\n    "%s")' % (s[:11], s[11:]))
    add(lambda s: 'String password = "%s"\n    + "%s";' % (s[:11], s[11:]))
    add(lambda s: "export DB_PASSWORD=%s\\\n%s" % (s[:11], s[11:]))
    add(lambda s: "db.password=\\\n    %s" % s)
    add(lambda s: json.dumps({"password": s[:11] + "\n" + s[11:]}))
    add(lambda s: "machine h.example.invalid login bob password %s" % s)
    add(lambda s: "<password><![CDATA[%s]]></password>" % s)
    add(lambda s: "<password>\n  %s\n</password>" % s)
    return out


def test_masker_over_lines():
    cases = over_lines()
    for s, text in cases:
        out = run("vorwatch-cloud", ["scrub"], text.encode())
        assert not shows(s, out), "a value over lines was not masked: %r" % text.replace(s, "<value>").replace(s[:11], "<a>").replace(s[11:], "<b>")
        assert out.count("\n") == text.count("\n"), "line count changed"


def test_masker_leaves_plain_text():
    plain = ("secrets: file /srv/app/.env\nTOKEN-WATCH: token age checked\nauth:\n  enabled: true\npassword:\n  file: /run/x\n"
             "secrets:\n  - name: db\n    mount: /x\npassword_min_length = 12\n"
             "a = \"one\" + \"two\"\nname: DB_HOST\nvalue: db.example.invalid\n<user>\n  bob\n</user>\n")
    assert run("vorwatch-cloud", ["scrub"], plain.encode()) == plain


def test_strix_description_over_lines():
    cases = over_lines()
    with tempfile.TemporaryDirectory() as t:
        with open(os.path.join(t, "vulnerabilities.json"), "w") as f:
            json.dump([{"id": "v%d" % i, "title": "F%d" % i, "severity": "high", "description": text,
                        "target": "https://app.example.invalid/"} for i, (_, text) in enumerate(cases)], f)
        with open(os.path.join(t, "run.json"), "w") as f:
            json.dump({"status": "completed"}, f)
        out_file = os.path.join(t, "imported.txt")
        run("vorwatch-review", ["import-strix", t, "--out", out_file], env={"VORWATCH_DIR": t})
        with open(out_file, encoding="utf-8") as f:
            out = f.read()
    assert out.count("FIND\tstrix") == len(cases), out[:300]
    for s, _ in cases:
        assert not shows(s, out), "an imported Strix description shows a secret"


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print("test_r11_leaks: passed")
