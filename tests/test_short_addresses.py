#!/usr/bin/env python3
"""Sign-in alerts that are sent on name a network; the log on the server keeps the full address."""
import os
import subprocess
import sys
import tempfile

if os.name == "nt":
    print("skipped: shell functions of a Linux tool")
    sys.exit(0)
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch")
CASES = [   # alert, what is sent
    ("NEW-ROOT-SIGNIN: root signed in over SSH with publickey from 198.51.100.77 (key SHA256:abc) at Dec 26 10:00:00 (first time seen)",
     "NEW-ROOT-SIGNIN: root signed in over SSH with publickey from 198.51.100.x (key SHA256:abc) at Dec 26 10:00:00 (first time seen)"),
    ("NEW-ROOT-SIGNIN: 2 more: over SSH from 192.0.2.4 | over SSH from 192.0.2.5; the full list: /x", "NEW-ROOT-SIGNIN: 2 more: over SSH from 192.0.2.x | over SSH from 192.0.2.x; the full list: /x"),
    ("NEW-ROOT-SIGNIN: root signed in on the console tty1 at 10:00:00", None),
    ("LOG-WATCH: Log: 20 or more failed SSH passwords from 2001:db8:1:2::3 | Log: root signed in over SSH with a password from 198.51.100.7 at Dec 26 10:00:00",
     "LOG-WATCH: Log: 20 or more failed SSH passwords from 2001:db8:1::x | Log: root signed in over SSH with a password from 198.51.100.x at Dec 26 10:00:00"),
    ("LOG-WATCH: Log: root signed in over SSH with a password from fe80::a1%eth0 at Dec 26", "LOG-WATCH: Log: root signed in over SSH with a password from fe80::x at Dec 26"),
    ("LOG-WATCH: Log: root signed in over SSH with a password from 2001:db8:1:2:3:4:5:6 at Dec 26", "LOG-WATCH: Log: root signed in over SSH with a password from 2001:db8:1::x at Dec 26"),
    ("LOG-WATCH: Log: root signed in over SSH with a password from ::1 at Dec 26", "LOG-WATCH: Log: root signed in over SSH with a password from ::x at Dec 26"),
    ("LOG-WATCH: Log: root signed in over SSH with a password from ::ffff:192.0.2.9 at Dec 26", "LOG-WATCH: Log: root signed in over SSH with a password from ::ffff:192.0.2.x at Dec 26"),
    ("SIGNIN-SUMMARY for 2026-12-26: root over SSH from 192.0.2.4 x3", "SIGNIN-SUMMARY for 2026-12-26: root over SSH from 192.0.2.x x3"),
    ("LIB-VULN-WATCH: x 1.2.3.4 has a known hole", None),
]
bad = 0
with tempfile.TemporaryDirectory() as d:
    with open(BIN, encoding="utf-8") as f:
        text = f.read()
    code = ""
    for name in ("_short_addresses", "alert"):
        at = text.index("\n%s() {\n" % name)
        code += text[at:text.index("\n}\n", at) + 3]
    script = 'DIR="$1"; LOG="$1/log"; DATE=now; ATTACK_TAGS=false; RUN_ALERTS=""; _allowed() { return 1; }\n' + code + 'alert "$2"; printf "%s" "$RUN_ALERTS"'
    for given, sent in CASES:
        out = subprocess.run(["bash", "-c", script, "x", d, given], capture_output=True, text=True).stdout.strip()
        with open(d + "/log", encoding="utf-8") as f:
            kept = f.read().splitlines()[-1]
        ok = out == (sent or given) and kept.endswith(given)
        # the lines that count as urgent still do, in the shell and in each sender
        if "root signed in over SSH with a password from" in given:
            for tool in ("vorwatch", "vorwatch-notify", "vorwatch-notify-chat", "vorwatch-notify-more"):
                with open(os.path.join(os.path.dirname(BIN), tool), encoding="utf-8") as f:
                    ok = ok and "with a password from [0-9a-fA-F.:%x]+" in f.read()
        bad += not ok
        print("%s  %s%s" % ("ok  " if ok else "FAIL", given[:70], "" if ok else "\n      sent %r\n      kept %r" % (out, kept)))
    broken = script.replace("DIR=", "sed() { return 1; }; DIR=", 1)
    out = subprocess.run(["bash", "-c", broken, "x", d, CASES[0][0]], capture_output=True, text=True).stdout.strip()
    ok = out.startswith("NEW-ROOT-SIGNIN: ") and "198.51" not in out
    bad += not ok
    print("%s  an alert is still sent when the shortening fails" % ("ok  " if ok else "FAIL"))
print("%d failed" % bad)
sys.exit(bool(bad))
