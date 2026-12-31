"""A long request name and a long re.match( argument: the names a pattern checks are looked up by their lengths,
not by every pair of word edges (25 seconds on 16 KB before). Synthetic code only."""
import importlib.machinery
import importlib.util
import os
import signal
import sys
import time

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("vcr_ma02", os.path.join(BIN, "vorwatch-coderules"))
cr = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(cr)
failed = []


def slow(*_):
    raise TimeoutError


TIMED = hasattr(signal, "SIGALRM")      # Windows has no alarm: the time taken is checked afterwards
if TIMED:
    signal.signal(signal.SIGALRM, slow)
    signal.alarm(10)
began = time.monotonic()
try:
    js = "const " + "x" * 8000 + " = req.query.q;\nconst y = req.query.r;\nre.match(" + "a " * 4000 + ")\n"
    if cr.tainted_names(js, False) != {"x" * 8000, "y"}:
        failed.append("js names")
    py = "x = request.args['q']\n" + "y" * 8000 + " = request.args['r']\nre.match(" + "a " * 4000 + ")\n"
    if cr.tainted_names(py, True) != {"x", "y" * 8000}:
        failed.append("py names")
except TimeoutError:
    failed.append("took over 10 s")
if TIMED:
    signal.alarm(0)
elif time.monotonic() - began > 10:
    failed.append("took over 10 s")
# still the same answers
for text, names, want in (("re.match(r'^\\w+$', user)", {"user", "us"}, {"user"}), ("re.fullmatch(p, a.b)", {"a", "b", "a.b"}, {"a", "b", "a.b"}),
                          ("x.test( name )", {"name", "nam"}, {"name"}), ("re.match(p, $a$b)", {"a", "b", "a$b"}, {"a", "b", "a$b"})):
    old = {n for n in names if cr.checked(n, text)}
    if cr.checked_names(names, text) != want or old != want:
        failed.append((text, cr.checked_names(names, text), old))
print("FAIL %s" % failed if failed else "ok   checked names are found in linear time")
sys.exit(1 if failed else 0)
