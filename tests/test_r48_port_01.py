#!/usr/bin/env python3
"""The stated Python minimum (3.9): README and install.sh say it, every bin/ Python file parses for it."""
import ast
import glob
import os
import sys
import warnings

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
warnings.simplefilter("ignore")


def read(name):
    with open(os.path.join(root, name), "rb") as f:
        return f.read()


bad = []
if b"`python3` 3.9 or newer" not in read("README.md"):
    bad.append("README.md does not state the minimum")
if b"version_info < (3, 9)" not in read("install.sh"):
    bad.append("install.sh does not warn about an older python3")
for path in glob.glob(os.path.join(root, "bin", "*")):
    if not os.path.isfile(path):
        continue
    data = read(path)
    if path.endswith(".py") or b"python" in data.split(b"\n", 1)[0]:
        try:
            ast.parse(data, path, feature_version=(3, 9))
        except SyntaxError as e:
            bad.append("%s:%s %s" % (os.path.basename(path), e.lineno, e.msg))
for line in bad:
    print("FAIL", line)
if not bad:
    print("ok")
sys.exit(1 if bad else 0)
