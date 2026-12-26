#!/usr/bin/env python3
"""vorwatch-tracee against sample events. No kernel and no Tracee needed."""
import json
import os
import subprocess
import sys
import tempfile

HELPER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-tracee")

NEW = {"name": "fileless_execution", "workload": {
    "process": {"hostPid": {"value": 41}, "thread": {"name": "sh"}, "executable": {"path": "/memfd:x"}},
    "container": {"id": "abcdef0123456789"}},
    "threat": {"name": "Fileless execution", "severity": "CRITICAL", "properties": {"signatureID": "TRC-105"}},
    "detectedFrom": {"data": [{"name": "argv", "strArray": {"value": [
        "curl", "-H", "Authorization: Bearer s3cretbearer", "-u", "bob:hunter2pw", "https://a:urlpass9@h/x",
        "DB_PASSWORD=envpass77", "--password", "flagpass55"]}}]}}
OLD = {"eventName": "anti_debugging", "processName": "evil\u001b[31m", "hostProcessId": 7,
       "executable": {"path": "/tmp/evil"},
       "metadata": {"Properties": {"signatureName": "Anti-Debugging detected", "signatureID": "TRC-102", "Severity": 2}},
       "args": [{"name": "syscall", "type": "string", "value": "ptrace"}]}
LOW = {"name": "quiet", "threat": {"name": "Low thing", "severity": 1}}
PLAIN = {"name": "sched_process_exec", "data": []}
SECRETS = ("s3cretbearer", "hunter2pw", "urlpass9", "envpass77", "flagpass55")


def lines(*events):
    return "".join(json.dumps(e) + "\n" for e in events)


def run(env, *args):
    r = subprocess.run([sys.executable, "-I", HELPER] + list(args), capture_output=True, encoding="utf-8",
                       env=dict(os.environ, **env), timeout=60)
    assert r.returncode == 0 and r.stdout.startswith("OK\t"), r.stdout + r.stderr
    return [l.split("\t") for l in r.stdout.splitlines()]


def rows(out, kind):
    return [l for l in out if l[0] == kind]


with tempfile.TemporaryDirectory() as d:
    log = os.path.join(d, "events.json")
    env = {"VORWATCH_DIR": d, "VORWATCH_TRACEE_LOG": "", "VORWATCH_TRACEE_MIN": "", "VORWATCH_TRACEE_MAX_ALERTS": ""}
    assert rows(run(env), "STAT")[0][1].startswith("not run"), "off by default"
    assert rows(run(env, log), "ERR"), "a missing log is not a clean result"
    with open(log, "w", newline="\n") as f:
        f.write(lines(NEW, NEW, OLD, LOW, PLAIN))

    out = run(env, log)
    finds = rows(out, "FIND")
    assert [f[2] for f in finds] == ["HIGH", "MEDIUM"], finds
    assert "seen 2 time(s)" in finds[0][4] and "container abcdef012345" in finds[0][4], finds
    text = json.dumps(out)
    assert not any(s in text for s in SECRETS) and "\\u001b" not in text, text

    out = run(env, "--alerts", log)
    assert [a[1] for a in rows(out, "ALERT")] == ["CRITICAL", "MEDIUM"], out
    assert not rows(run(env, "--alerts", log), "ALERT"), "read lines do not alert again"
    half = json.dumps(dict(OLD, executable={"path": "/opt/other"}))
    with open(log, "a", newline="\n") as f:
        f.write(lines(NEW) + half[:20])
    out = run(env, "--alerts", log)
    assert not rows(out, "ALERT") and not rows(out, "ERR"), "a repeat is quiet and a half line waits: %s" % out
    with open(log, "a", newline="\n") as f:
        f.write(half[20:] + "\n")
    assert len(rows(run(env, "--alerts", log), "ALERT")) == 1

    with open(log, "w", newline="\n") as f:        # rotated
        f.write("junk\n" + lines(*[dict(OLD, executable={"path": "/tmp/p%d" % i}) for i in range(8)]))
    out = run(dict(env, VORWATCH_TRACEE_MAX_ALERTS="3"), "--alerts", log)
    assert len(rows(out, "ALERT")) == 4 and "5 more" in rows(out, "ALERT")[-1][2], out
    assert rows(out, "ERR"), "junk is reported"
    assert len(rows(run(dict(env, VORWATCH_TRACEE_MIN="low"), log), "FIND")) == 8
print("test_tracee: passed")
