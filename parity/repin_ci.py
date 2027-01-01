#!/usr/bin/env python3
"""Maintainer tool: move the Vorwatch commit pinned in templates/ci/ and docs/CI.md.

  python3 parity/repin_ci.py FULL_COMMIT_HASH

Run it after the release commit is pushed to the public repository, then commit what it changed."""
import os
import re
import subprocess
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def main(argv, root=ROOT):
    if len(argv) != 1 or not re.fullmatch(r"[0-9a-f]{40}", argv[0]):
        sys.stderr.write(__doc__ + "\n")
        return 2
    new = argv[0]

    def git(*args):
        return subprocess.run(["git", "-C", root] + list(args), capture_output=True, text=True)

    def version(text):
        found = re.search(r'"version":\s*"([^"]+)"', text)
        return found.group(1) if found else None

    shown = git("show", new + ":package.json")
    with open(os.path.join(root, "package.json"), encoding="utf-8") as f:
        want = version(f.read())
    if shown.returncode or version(shown.stdout) != want:
        sys.stderr.write("%s is not a commit here whose package.json says %s; nothing was changed\n" % (new, want))
        return 2
    folder = os.path.join(root, "templates", "ci")
    paths = [os.path.join(folder, n) for n in sorted(os.listdir(folder))] + [os.path.join(root, "docs", "CI.md")]
    with open(os.path.join(folder, "github-actions.yml"), encoding="utf-8") as f:
        old = re.search(r'VORWATCH_COMMIT: "([0-9a-f]{40})"', f.read()).group(1)
    for path in paths:
        with open(path, "rb") as f:
            data = f.read()
        if old.encode() in data:
            with open(path, "wb") as f:
                f.write(data.replace(old.encode(), new.encode()))
            print("changed %s" % os.path.relpath(path, root))
    if not git("branch", "-r", "--contains", new).stdout.strip():
        print("warning: no remote branch here holds %s: push it, or the templates cannot fetch it" % new)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
