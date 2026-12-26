import importlib.machinery
import importlib.util
import os
import re
import sys
import time

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "..", "bin")
sys.path.insert(0, HERE)
from fixtures_code import CLEAN, VULN  # noqa: E402

_l = importlib.machinery.SourceFileLoader("cm", os.path.join(BIN, "vorwatch-coderules-more"))
cm = importlib.util.module_from_spec(importlib.util.spec_from_loader("cm", _l))
_l.exec_module(cm)

bad = 0
if set(VULN) != set(cm.LANGS.values()) - set(cm.TEMPLATES) or set(CLEAN) != set(VULN):
    bad, _ = 1, print("a language has no fixtures")
if cm.markup.self_test():     # the template rules carry their own planted and clean pairs
    bad += 1
    print(cm.markup.self_test())
for lang in VULN:
    want = {(m.group(1), n) for n, l in enumerate(VULN[lang].split("\n"), 1) for m in [re.search(r"EXPECT ([\w\-]+)", l)] if m}
    missing = (set(cm.SINKS[lang]) | set(cm.FIXED[lang])) - {r for r, _ in want}
    got, false = cm.scan_text(VULN[lang], lang), cm.scan_text(CLEAN[lang], lang)
    ok = got == want and not false and not missing
    bad += not ok
    print("%-7s %s  rules %d  found %d/%d  false %d" % (lang, "ok  " if ok else "FAIL", len(want), len(got & want), len(want), len(false)))
    if not ok:
        print("   missed", sorted(want - got), "extra", sorted(got - want), "clean", sorted(false), "no fixture", sorted(missing))
big = "\n".join(VULN["java"] for _ in range(400))
start = time.time()
cm.scan_text(big, "java")
print("speed: %d lines of dense Java in %.1f s" % (big.count("\n"), time.time() - start))
worst = 0
for unit in ("a ", "a.", "a  ", "x, ", "[] ", "@a ", "#[a] ", "a* ", "((", "\" ", "' ", "curl ", "| ", "r#", "//", "/*", "a::b "):
    for tail in (" =", ".to_i", ".toInt()", ".lastPathComponent", " (", ";"):
        for lang in VULN:
            text = (unit * 3000)[:2900] + tail
            t = time.time()
            cm.scan_text(text, lang)
            worst = max(worst, time.time() - t)
print("worst hostile line: %.2f s" % worst)
bad += worst > 3
print("code self-test:", cm.self_test() or "ok")
sys.exit(1 if bad else 0)
