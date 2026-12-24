"""Comment text from SARIF, and the example workflow posts nothing."""
import importlib.machinery
import importlib.util
import os
import sys

sys.dont_write_bytecode = True
PKG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
loader = importlib.machinery.SourceFileLoader("pc", os.path.join(PKG, "bin", "vorwatch-prcomment"))
pc = importlib.util.module_from_spec(importlib.util.spec_from_loader("pc", loader))
loader.exec_module(pc)


def result(path, level, text):
    return {"level": level, "message": {"text": text},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": path}, "region": {"startLine": 3}}}]}


sarif = {"runs": [{"results": [result("b.py", "note", "low one"), result("a%20x.py", "error", "see @team <img> | http://x"),
                               result("old.py", "error", "old")],
                   "invocations": [{"toolExecutionNotifications": [{"level": "warning"}]}]}]}
out = pc.build(sarif, {"a x.py", "b.py"})
failed = [n for n, ok in (
    ("changed files only", "2 finding(s) in changed files" in out and "old.py" not in out and "1 finding(s) in unchanged" in out),
    ("high first", out.index("HIGH") < out.index("LOW")),
    ("no mention, markup or link", "@team" not in out and "<img>" not in out and "http://" not in out),
    ("gaps said", "Not everything was checked" in out),
    ("limit", "1 more are in" in pc.build(sarif, {"a x.py", "b.py"}, 1)),
) if not ok]
with open(os.path.join(PKG, "ci-templates", "github-pr-comment.yml"), encoding="utf-8") as f:
    flow = f.read()
if "pull-requests: write" in flow or "secrets." in flow or "gh pr comment" in flow:
    failed.append("the example must not post")
print("FAIL " + ", ".join(failed) if failed else "ok    pull-request comment")
sys.exit(1 if failed else 0)
