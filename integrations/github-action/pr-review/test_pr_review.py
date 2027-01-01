#!/usr/bin/env python3
"""Mock-only checks for the PR review workflow and the line notes it relies on. No network, no git."""
import importlib.machinery
import importlib.util
import os
import re
import sys
import tempfile
import json

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "..", "..", "..", "bin")
sys.dont_write_bytecode = True

with open(os.path.join(HERE, "vorwatch-pr-review.yml"), encoding="utf-8") as f:
    yml = f.read()
uses = re.findall(r"uses:\s*(\S+)", yml)
assert uses and all(re.search(r"@[0-9a-f]{40}$", u) for u in uses), "actions must be pinned"
assert not re.search(r"^\s*pull_request_target:", yml, re.M)
assert "permissions: {}" in yml and re.findall(r"(\S+): write", yml) == ["pull-requests"]
assert yml.count("persist-credentials: false") == 2
for block in re.findall(r"run: \|\n((?:          .*\n)+)", yml):
    assert "${{" not in block, "no expressions inside shell text"

loader = importlib.machinery.SourceFileLoader("vwci", os.path.join(BIN, "vorwatch-ci"))
ci = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwci", loader))
loader.exec_module(ci)

posted, comments = [], []


class Cloud:
    urllib = __import__("urllib.error").error and __import__("urllib")

    @staticmethod
    def call(kind, url, why, headers, body, opted, method=None):
        if body is None:
            return list(comments)
        posted.append((method, url, body))
        if method is None:
            comments.append({"id": len(comments) + 1, "body": body["body"], "user": {"login": "github-actions[bot]"}})
        return {}


class Loader:
    @staticmethod
    def load(name):
        return Cloud


ci.vwg = Loader
ci.added_lines = lambda folder, base, head: {"a.py": {3}}
ci.git = lambda folder, *a: ""
ci.code_span = lambda appscan, s: "`%s`" % s
with tempfile.TemporaryDirectory() as tmp:
    event = os.path.join(tmp, "event.json")
    with open(event, "w", encoding="utf-8") as f:
        json.dump({"pull_request": {"number": 7, "head": {"sha": "a" * 40}}}, f)
    for key in list(os.environ):
        if key.startswith(("CI_", "GITHUB_", "GITLAB_", "VORWATCH_")):
            del os.environ[key]
    os.environ.update(GITHUB_EVENT_PATH=event, GITHUB_REPOSITORY="o/r", GITHUB_BASE_REF="main", VORWATCH_DIR=tmp)
    entry = {"id": "x1", "sev": "HIGH", "what": "bad thing", "path": "a.py", "line": 3}
    other = dict(entry, id="x2", line=9)
    assert "set VORWATCH_COMMENT_TOKEN" in ci.post_annotations(None, [entry], tmp, tmp) and not posted
    os.environ["VORWATCH_COMMENT_TOKEN"] = "test-token"
    assert "1 posted" in ci.post_annotations(None, [entry, other], tmp, tmp)
    assert posted[0][2]["line"] == 3 and posted[0][2]["path"] == "a.py"
    assert "0 posted, 0 updated, 1 unchanged" in ci.post_annotations(None, [entry, other], tmp, tmp)
    assert len(posted) == 1
    assert "1 updated" in ci.post_annotations(None, [dict(entry, sev="LOW")], tmp, tmp)
    assert posted[-1][0] == "PATCH"
    # a note by someone else that copies our marker is neither trusted as posted nor edited
    comments[:] = [dict(c, user={"login": "someone"}) for c in comments]
    n = len(posted)
    assert "1 posted" in ci.post_annotations(None, [dict(entry, sev="LOW")], tmp, tmp)
    assert posted[n][0] is None
print("pr review: ok")
