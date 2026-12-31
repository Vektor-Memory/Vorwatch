#!/usr/bin/env python3
"""The code scanners must not take quadratic time on a large file (synthetic input only)."""
import gc
import importlib.machinery
import importlib.util
import os
import sys
import time

BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")
sys.path.insert(0, BIN)


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    sys.modules[loader.name] = module
    loader.exec_module(module)
    return module


gc.set_threshold(50000, 20, 20)      # as the scanners set it
cr, more = load("vorwatch-coderules"), load("vorwatch-coderules-more")


REFERENCE = 0.3


def speed():
    """CPU seconds for a fixed piece of work, against the machine the limits were set on: at least 1"""
    start = time.process_time()
    words = {}
    for i in range(1000000):
        words["w%d" % (i % 50000)] = i
    return max(1.0, (time.process_time() - start) / REFERENCE)


def within(label, seconds, fn):
    """CPU time, not the clock, so that waiting for a busy machine does not count; a slower CPU raises the limit"""
    before = speed()
    start = time.process_time()
    result = fn()
    took = time.process_time() - start
    seconds *= max(before, speed())
    print("%s: %d ms CPU (limit %.1fs)" % (label, took * 1000, seconds))
    assert took < seconds, "%s took %.1fs" % (label, took)
    return result


# every limit is well above the time now and well below the time before
js = "".join("var v%d=req.query.a%d;" % (i, i) for i in range(8000)) + "\n"
within("one-line assignments", 5, lambda: list(cr.check_file("a.js", js)))        # was 15 s
py = "from flask import request\n" + "".join(
    "@app.route('/a%d', methods=['POST'])\ndef f%d():\n    os.system('ls ' + request.args['q'])\n" % (i, i) for i in range(6000))
found = within("python routes", 14, lambda: list(cr.check_file("a.py", py)))      # was about 18 s
assert len(found) >= 6000
for lang, head, row, tail in (("ruby", "def f\n a0 = params[:q]\n", " a%d = a%d + 'x'\n", " system(a9000)\nend\n"),
                              ("c", "int main(int argc,char**argv){\n char *a0=argv[1];\n", " char *a%d=a%d;\n", " system(a9000);\n}\n")):
    text = head + "".join(row % (i + 1, i) for i in range(9000)) + tail
    assert within(lang + " chain", 4, lambda: more.scan_text(text, lang, []))     # was 5 to 6 s

# the lookups agree with a search for each name
for text, names in (("re.test( ab$c) x.includes(d)\n  e.match(/x/) re.fullmatch(p, f) if g not in h:", {"a", "ab", "ab$", "ab$c", "b", "d", "e", "f", "g", "h"}),):
    assert cr.checked_names(names, text) == {"ab", "ab$", "ab$c", "d", "e", "f", "g"}, cr.checked_names(names, text)
print("ok")
