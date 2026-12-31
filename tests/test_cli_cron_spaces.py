#!/usr/bin/env python3
"""`vorwatch install` from a folder with a space: the cron line must still run the program, be recognised
on a second install and be removed by uninstall. A fake crontab in a temporary folder; nothing is scheduled."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI = os.path.join(ROOT, "bin", "vorwatch").replace("\\", "/")
BASH = shutil.which("bash") if os.name != "nt" else r"C:\Program Files\Git\bin\bash.exe"

SCRIPT = r'''
for f in _cron_word _cron_lines cmd_install _uncron; do eval "$(sed -n "/^$f() {/,/^}/p" "$0")"; done
ok() { :; }; warn() { echo "WARN $*"; }; info() { :; }; cmd_baseline() { :; }; id() { echo 1000; }
cd "$1" || exit 9
prog="$PWD/my tool's 100% dir/vorwatch"
mkdir -p "${prog%/*}"
printf '#!/bin/sh\necho "ran $1"\n' > "$prog"; chmod +x "$prog"
readlink() { echo "$prog"; }
crontab() { case "$1" in -l) cat tab 2>/dev/null ;; -) cat > tab.new; mv tab.new tab ;; esac; }
CRON_SCHEDULE="*/15 * * * *"; CRONLOG="$PWD/cron.log"; EMAIL_TO=""; BASELINE=/nonexistent
cmd_install; cmd_install
echo "lines=$(grep -c . tab)"
cmd=$(sed -n '1s/^\([^ ]* \)\{5\}//p' tab); cmd=${cmd//\\%/%}   # as cron does
sh -c "$cmd"; cat cron.log
grep -qE "vorwatch'? check" tab && echo status-sees-it
_uncron "$prog"; echo "left=$(grep -c . tab)"
'''


class CronSpaces(unittest.TestCase):
    def test_path_with_space(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        script = os.path.join(d, "t.sh")
        with open(script, "w", newline="\n") as f:
            f.write(SCRIPT.replace('"$0"', '"$2"'))
        r = subprocess.run([BASH, script.replace("\\", "/"), d.replace("\\", "/"), CLI], capture_output=True, text=True, timeout=120)
        out = r.stdout.splitlines()
        for want in ("lines=1", "ran check", "status-sees-it", "left=0"):
            self.assertIn(want, out, r.stdout + r.stderr)


if __name__ == "__main__":
    sys.exit(unittest.main())
