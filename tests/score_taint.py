"""Score taint findings on BenchmarkPython (read only). python -I score_taint.py TAINT CODERULES TARGETS"""
import collections, csv, importlib.machinery, importlib.util, os, sys, time

sys.dont_write_bytecode = True


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, path)
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(mod)
    return mod


taint, cr = load("t", sys.argv[1]), load("cr", sys.argv[2])
T = os.path.join(sys.argv[3], "BenchmarkPython")
CATS = "cmdi codeinj deserialization ldapi pathtraver redirect sqli trustbound xpathi xss xxe".split()
read = lambda p: open(p, encoding="utf-8", errors="replace").read()
expected = {r[0]: (r[1], r[2] == "true") for r in csv.reader(open(os.path.join(T, "expectedresults-0.1.csv"))) if not r[0].startswith("#")}


def category(rule, path, n):
    if rule != "injection":
        return rule
    text = read(path).split("\n")[n - 1]
    return "codeinj" if "eval(" in text or "exec(" in text else "cmdi"


def table(found, label, seconds):
    print("\n%s (%.1f s)\n%-14s %5s %5s %5s %5s %6s %6s %6s" % (label, seconds, "half", "TP", "FP", "TN", "FN", "prec", "recall", "score"))
    for half, parity in (("development", 0), ("held-out", 1)):
        c = collections.defaultdict(collections.Counter)
        for name, (cat, real) in expected.items():
            if cat in CATS and int(name[-5:]) % 2 == parity:
                hit = cat in found.get(name, ())
                c[cat][("T" if real == hit else "F") + ("P" if hit else "N")] += 1
        k = sum(c.values(), collections.Counter())
        score = sum(c[x]["TP"] / max(1, c[x]["TP"] + c[x]["FN"]) - c[x]["FP"] / max(1, c[x]["FP"] + c[x]["TN"]) for x in c) / len(c)
        print("%-14s %5d %5d %5d %5d %5.1f%% %5.1f%% %6.1f" % (half, k["TP"], k["FP"], k["TN"], k["FN"], 100 * k["TP"] / max(1, k["TP"] + k["FP"]),
              100 * k["TP"] / max(1, k["TP"] + k["FN"]), 100 * score))


print("Python %d.%d" % sys.version_info[:2])
start, single = time.time(), {}
for name in expected:
    p = os.path.join(T, "testcode", name + ".py")
    single[name] = {category(a, p, n) for a, b, n in cr.check_file(p, read(p)) if a in taint.TAINT}
table(single, "vorwatch-coderules, file by file", time.time() - start)

start = time.time()
found, problems, stats = taint.scan(T, sys.argv[2], 600)
seconds = time.time() - start
deep = collections.defaultdict(set)
for path, n, rule, chain in found:
    deep[os.path.basename(chain[0][0] if chain else path)[:-3]].add(category(rule, path, n))
table(deep, "vorwatch-taint, whole project", seconds)
print("files", stats, "findings", len(found), "through calls", sum(bool(f[3]) for f in found), "problems", len(problems), problems[:3])
if "--misses" in sys.argv:
    for name, (cat, real) in sorted(expected.items()):
        if cat in CATS and int(name[-5:]) % 2 == 0 and real != (cat in deep.get(name, ())):
            print(name, cat, "FN" if real else "FP", "(file-by-file was right)" if real == (cat in single[name]) else "")
