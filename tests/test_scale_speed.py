#!/usr/bin/env python3
"""Time limits for the triage and check steps on large inputs, and the output they must keep."""
import datetime
import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile
import time

BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "bin")
sys.dont_write_bytecode = True
_l = importlib.machinery.SourceFileLoader("vwt", os.path.join(BIN, "vorwatch-triage"))
vwt = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwt", _l))
_l.exec_module(vwt)
fails = []


def check(name, ok, note=""):
    print("%s %s %s" % ("PASS" if ok else "FAIL", name, note))
    if not ok:
        fails.append(name)


def finding(i):
    return {"ids": ["GHSA-x-%d" % i], "package": "pkg%d" % i, "version": "1.0", "eco": "npm", "path": "a", "line": 0,
            "what": "w", "check": "libs", "tool": "vorwatch"}


# 4000 decisions against 4000 findings: the last decision that applies wins, and only the matching ones are tried
decisions = [{"id": "GHSA-x-%d" % i, "package": "npm:pkg%d" % i, "state": "in_triage"} for i in range(4000)]
decisions.append({"id": "GHSA-x-7", "package": "npm:pkg7", "state": "false_positive", "detail": "d"})
cache, today = {}, datetime.date.today()
start = time.time()
got = [vwt.decide(decisions, [finding(i)], today, "", cache)[0] for i in range(4000)]
took = time.time() - start
check("triage: decide on 4000 x 4000 is fast", took < 3, "%d ms" % (took * 1000))
check("triage: each finding gets its own decision", all(d["id"] == "GHSA-x-%d" % i for i, d in enumerate(got)))
check("triage: the last decision wins", got[7]["state"] == "false_positive")

# the same checks with a state file that already holds 4000 of 4001 findings
if os.name != "posix":
    print("SKIP libraries: check_libraries is part of a Linux shell script")
else:
    with tempfile.TemporaryDirectory() as tmp:
        script = r'''
set +u
eval "$(sed '/^case "${1:-help}" in$/,$d' "$0")"
set -u
DIR=$1; LIB_SCAN=true; LIB_STATE=$DIR/lib-state; LIB_ERRSTATE=$DIR/lib-err; LIB_STATS=$DIR/lib-stats
LIB_FINDINGS=$DIR/libs-findings.txt; LIB_MIN_SEVERITY=HIGH; LIB_MAX_ALERTS=5; LIB_HOURS=24
_libgate() { return 0; }; _cve_history() { cat >/dev/null; }; _set_aside() { printf '%s\n' "$1"; }; _helper_bin() { :; }
alert() { echo "$1" >> "$DIR/alerts"; }
scan_libraries() { cat "$DIR/scan"; }
for i in $(seq 1 4000); do echo "npm p$i 1.0 G-$i"; done > "$LIB_STATE"
for i in $(seq 1 4001); do printf 'FIND\tnpm\tp%s\t1.0\tG-%s\tHIGH\t2.0\t/srv/a\t\n' "$i" "$i"; done > "$DIR/scan"
check_libraries
'''
        start = time.time()
        subprocess.run(["bash", "-c", script, os.path.join(BIN, "vorwatch"), tmp], check=True, env=dict(os.environ, HOME=tmp, VORWATCH_DIR=tmp))
        took = time.time() - start
        with open(os.path.join(tmp, "alerts")) as f:
            alerts = f.read().splitlines()
        check("libraries: 4001 findings against a full state file are fast", took < 8, "%d ms" % (took * 1000))
        check("libraries: only the new one alerts", len(alerts) == 1 and "p4001 1.0 has G-4001" in alerts[0], str(alerts[:3]))

print("%d failed" % len(fails))
sys.exit(1 if fails else 0)
