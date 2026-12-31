#!/usr/bin/env python3
"""round 14: uninstall --purge deleted a file someone kept in the data folder when its name fitted one of the patterns
for Vorwatch's own state files (team-findings.txt matched *-findings.txt). Seen live in a throwaway container
(repro/purge). Here only _purge_data runs, on a temporary folder."""
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def purge_data_code():
    with open(os.path.join(BIN, "vorwatch"), encoding="utf-8") as f:
        text = f.read()
    m = (re.search(r'^# the files with a patterned name.*?^_purge_data\(\) \{.*?^\}\n', text, re.M | re.S)
         or re.search(r'^_purge_data\(\) \{.*?^\}\n', text, re.M | re.S))
    assert m, "the _purge_data block was not found"
    return m.group(0)


def run(folder):
    r = subprocess.run(["bash", "-c", purge_data_code() + '\n_purge_data "$1"', "x", folder], capture_output=True,
                       text=True, timeout=60)
    assert r.returncode in (0, 1), r.stderr


def test_users_files_with_patterned_names_are_kept():
    if os.name != "posix" or not shutil.which("bash"):   # _purge_data is part of a Linux shell script
        return
    with tempfile.TemporaryDirectory() as t:
        d = os.path.join(t, "vorwatch")
        os.makedirs(os.path.join(d, "notify-state"))
        own = ["alerts.log", "baseline.txt", ".vorwatch-data", "libs-findings.txt", "fim-state.txt", "dropper-state.txt.list",
               "app-stamp", "vuln-cache.txt", "extra-stats.txt", "probe-h-443.txt", "once-hostlogs.txt"]
        users = ["team-findings.txt", "project-state.txt", "my-cache.txt", "weekly-stats.txt", "deploy-stamp", "notes.txt"]
        for n in own + users:
            with open(os.path.join(d, n), "w") as f:
                f.write("x\n")
        run(d)
        left = sorted(os.listdir(d))
        assert left == sorted(users), left


def test_a_folder_of_only_vorwatch_files_is_removed():
    if os.name != "posix" or not shutil.which("bash"):   # _purge_data is part of a Linux shell script
        return
    with tempfile.TemporaryDirectory() as t:
        d = os.path.join(t, "vorwatch")
        os.makedirs(d)
        for n in ("alerts.log", "baseline.txt", ".vorwatch-data", "app-findings.txt", "libs-error-state.txt", "kev-cache.txt"):
            with open(os.path.join(d, n), "w") as f:
                f.write("x\n")
        run(d)
        assert not os.path.exists(d)


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print("test_r14_purge: " + ("passed" if os.name == "posix" else "skipped, needs Linux"))
