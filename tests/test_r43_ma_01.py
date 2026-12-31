"""Many sinks and many request names in one JavaScript file: the early-exit checks are found once, not before every call.
Both vorwatch-coderules and vorwatch-taint took about 40 seconds on this 30 KB file. Synthetic code only."""
import importlib.machinery
import importlib.util
import os
import signal
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("vcr_ma01", os.path.join(BIN, "vorwatch-coderules"))
cr = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(cr)

names = "".join("  const v%d = req.query.q%d;\n" % (i, i) for i in range(40))
body = "app.get('/x', (req, res) => {\n" + names + "  db.query(v1);\n" * 2000 + "});\n"
text = "const express = require('express');\nconst app = express();\n" + body
failed = []


def slow(*_):
    raise TimeoutError


TIMED = hasattr(signal, "SIGALRM")      # Windows has no alarm: the time taken is checked afterwards
if TIMED:
    signal.signal(signal.SIGALRM, slow)
    signal.alarm(10)
began = time.monotonic()
try:
    found = [f for f in cr.check_file("/tmp/app.js", text) if f[0] == "sqli"]
    if len(found) != 2000:
        failed.append("coderules found %d of 2000" % len(found))
except TimeoutError:
    failed.append("coderules took over 10 s")
if TIMED:
    signal.alarm(0)
elif time.monotonic() - began > 10:
    failed.append("took over 10 s")
# the guards still work
guarded = "const to = req.query.to;\nif (!to.startsWith('/') || to.startsWith('//')) return;\nres.redirect(to);\n"
if [f for f in cr.check_file("/tmp/g.js", guarded) if f[0] == "redirect"]:
    failed.append("guarded redirect reported")
if not [f for f in cr.check_file("/tmp/g.js", "const to = req.query.to;\nres.redirect(to);\nif (!to.startsWith('/') || to.startsWith('//')) return;\n")
        if f[0] == "redirect"]:
    failed.append("check after the redirect counted")
with tempfile.TemporaryDirectory() as t:
    with open(os.path.join(t, "app.js"), "w") as f:
        f.write(text)
    try:
        out = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-taint"), t], capture_output=True, text=True, timeout=10).stdout
        if out.count("\n") < 2000:
            failed.append("taint found too little")
    except subprocess.TimeoutExpired:
        failed.append("taint took over 10 s")
print("FAIL %s" % failed if failed else "ok   early-exit checks are found once per JavaScript file")
sys.exit(1 if failed else 0)
