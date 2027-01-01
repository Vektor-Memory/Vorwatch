#!/usr/bin/env python3
"""parity/repin_ci.py moves every pinned hash and refuses a commit it cannot check. Synthetic repository, offline."""
import importlib.util
import os
import subprocess
import sys
import tempfile

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("repin", os.path.join(ROOT, "parity", "repin_ci.py"))
repin = importlib.util.module_from_spec(spec)
spec.loader.exec_module(repin)


def put(root, rel, text):
    os.makedirs(os.path.dirname(os.path.join(root, rel)), exist_ok=True)
    with open(os.path.join(root, rel), "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def read(root, rel):
    with open(os.path.join(root, rel), encoding="utf-8") as f:
        return f.read()


def git(root, *args):
    return subprocess.run(["git", "-C", root, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                           "-c", "commit.gpgsign=false"] + list(args), capture_output=True, text=True, check=True).stdout.strip()


old = "a" * 40
files = ("templates/ci/github-actions.yml", "templates/ci/Jenkinsfile", "docs/CI.md")
with tempfile.TemporaryDirectory() as root:
    put(root, "package.json", '{"version": "1.0.0"}\n')
    for rel in files:
        put(root, rel, 'VORWATCH_COMMIT: "%s"\n' % old)
    git(root, "init", "-q")
    git(root, "add", "-A")
    git(root, "commit", "-qm", "one")
    new = git(root, "rev-parse", "HEAD")
    for bad in (["main"], ["b" * 40], []):
        assert repin.main(bad, root) == 2, bad
        assert all(old in read(root, rel) for rel in files)
    assert repin.main([new], root) == 0
    assert all(new in read(root, rel) and old not in read(root, rel) for rel in files)

# the real templates and the guide name one and the same commit, so the tool misses none
import re
pins = set()
folder = os.path.join(ROOT, "templates", "ci")
for path in [os.path.join(folder, n) for n in os.listdir(folder)] + [os.path.join(ROOT, "docs", "CI.md")]:
    with open(path, encoding="utf-8") as f:
        text = f.read()
    pins.update(re.findall(r"VORWATCH_COMMIT[^\n]{0,40}?\b([0-9a-f]{40})\b", text))
assert len(pins) == 1, pins
print("ok")
