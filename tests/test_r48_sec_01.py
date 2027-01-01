#!/usr/bin/env python3
"""A scanned repository cannot redirect a CI report (comment.md, or --out vorwatch-reports) through a link."""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CI = os.path.join(HERE, "..", "bin", "vorwatch-ci")

with tempfile.TemporaryDirectory() as t:
    repo, victim, other = os.path.join(t, "repo"), os.path.join(t, "victim"), os.path.join(t, "other")
    os.makedirs(os.path.join(repo, "vorwatch-reports"))
    os.makedirs(other)
    with open(victim, "w") as f:
        f.write("keep\n")
    planted = os.path.join(repo, "vorwatch-reports", "comment.md")
    try:
        os.symlink(victim, planted)
    except (OSError, NotImplementedError):
        print("SKIP: links cannot be made here")
        sys.exit(0)
    env = dict(os.environ, VORWATCH_DIR=os.path.join(t, "data"))

    def run():
        return subprocess.run([sys.executable, "-I", CI, ".", "--out", "vorwatch-reports"], cwd=repo, env=env,
                              capture_output=True, text=True, errors="replace", timeout=600)

    run()
    assert not os.path.islink(planted), "the planted comment.md link was left in place"
    os.rename(os.path.join(repo, "vorwatch-reports"), os.path.join(t, "first"))
    os.symlink(other, os.path.join(repo, "vorwatch-reports"), target_is_directory=True)
    r = run()
    assert r.returncode == 2 and not os.listdir(other), "reports were written through a linked vorwatch-reports"
print("PASS")
