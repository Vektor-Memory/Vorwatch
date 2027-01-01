"""Vorwatch benchmark kit. See METHOD.md.

    python -I bench.py owasp-python | owasp-java | juliet-java | juliet-c | juliet-cs | deps | report

Each benchmark command fetches its source at the pinned version, checks it, runs Vorwatch, scores it and
rewrites RESULTS.md. Benchmark code is read as text only; nothing in it is built, imported or run."""
import argparse, collections, csv, datetime, hashlib, importlib.machinery, importlib.util, json, os, platform
import re, shutil, subprocess, sys, tarfile, time, urllib.request, zipfile
from concurrent.futures import ProcessPoolExecutor

sys.dont_write_bytecode = True
# NIST's CDN refuses urllib's default agent with 403; say who we are instead.
USER_AGENT = "vorwatch-benchmarks (+https://github.com/Vektor-Memory/Vorwatch)"
HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(HERE, "results")
SOURCES = json.load(open(os.path.join(HERE, "sources.json"), encoding="utf-8"))
ENGINE = re.compile(r"^vorwatch-(coderules|coderules-more|taint|libscan|flowcore|[a-z]+flow)$")


def read(p):
    with open(p, encoding="utf-8", errors="replace") as f:
        return f.read()


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


# ---------------------------------------------------------------- fetching and checking

def git(args, cwd):
    return subprocess.run(["git", "-c", "core.hooksPath=" + os.devnull, "-c", "core.longpaths=true", "-c", "core.symlinks=false"] + args,
                          cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def repo(key, data, src=None):
    s = SOURCES[key]
    root = src or os.path.join(data, key)
    if not os.path.isdir(os.path.join(root, ".git")):
        if src:
            sys.exit("--src is not a git checkout")
        os.makedirs(root, exist_ok=True)
        git(["init", "-q"], root)
        git(["config", "core.autocrlf", "false"], root)
        git(["fetch", "-q", "--depth", "1", s["url"], s["commit"]], root)
        git(["checkout", "-q", "FETCH_HEAD"], root)
    if git(["rev-parse", "HEAD"], root) != s["commit"] or git(["rev-parse", "HEAD^{tree}"], root) != s["tree"]:
        sys.exit("%s: wrong commit or tree" % key)
    if git(["status", "--porcelain"], root):
        sys.exit("%s: the checkout has local changes" % key)
    return root


def download(url, digest, dest):
    if not os.path.exists(dest):
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=60) as r, open(dest + ".part", "wb") as f:
            shutil.copyfileobj(r, f, 1 << 20)
        os.replace(dest + ".part", dest)
    if sha(dest) != digest:
        sys.exit("checksum mismatch: " + os.path.basename(dest))
    return dest


CASE = re.compile(r"^(CWE(\d+)_.*?_\d\d)(?:[a-z]|_bad|_base|_good\w*)?\.(c|cpp|java|cs)$")
CWES = {22, 23, 36, 78, 80, 81, 83, 89, 90, 113, 121, 122, 124, 126, 127, 134, 190, 242, 319, 327, 328, 338, 369, 415, 416, 476,
        502, 601, 611, 614, 643, 676}


def juliet_cases(root):
    """{(cwe, id): [relative files]} for an extracted suite laid out as CWE<n>/<file>"""
    cases = collections.defaultdict(list)
    for d in sorted(os.listdir(root)):
        if not (d.startswith("CWE") and d[3:].isdigit()):
            continue
        for name in sorted(os.listdir(os.path.join(root, d))):
            m = CASE.match(name)
            if m and int(m.group(2)) in CWES:
                cases[(int(m.group(2)), m.group(1) + "." + m.group(3))].append(d + "/" + name)
    return cases


def juliet_half(cid):
    """0 development, 1 held-out; the flow variants (_NN) of one template, C and C++ alike, share a half"""
    return int(hashlib.sha1(re.sub(r"_\d\d\.\w+$", "", cid).encode()).hexdigest(), 16) % 2


def content_digest(root, cases):
    h = hashlib.sha256()
    for rel in sorted(f for files in cases.values() for f in files):
        h.update(("%s\0%s\n" % (rel, sha(os.path.join(root, rel)))).encode())
    return h.hexdigest()


def juliet_source(key, data, src=None):
    s = SOURCES[key]
    root = src or os.path.join(data, key)
    if not src and not os.path.exists(os.path.join(root, ".complete")):
        z = download(s["url"], s["sha256"], os.path.join(data, "zips", s["url"].rsplit("/", 1)[-1]))
        with zipfile.ZipFile(z) as zf:
            for n in zf.namelist():
                m = CASE.match(n.rsplit("/", 1)[-1])
                if m and "testcases/" in n and int(m.group(2)) in CWES:
                    p = os.path.join(root, "CWE%d" % int(m.group(2)), os.path.basename(n))
                    os.makedirs(os.path.dirname(p), exist_ok=True)
                    with open(p, "wb") as f:
                        f.write(zf.read(n))
        open(os.path.join(root, ".complete"), "w").close()
    cases = juliet_cases(root)
    got = content_digest(root, cases)
    if got != s["content_sha256"]:
        sys.exit("%s: extracted files differ from the pinned set (%s)" % (key, got))
    return root, cases


# ---------------------------------------------------------------- the code under test

def snapshot(data, bin_dir):
    """Copy Vorwatch before running, so a change during the run cannot mix two versions."""
    dest = os.path.join(data, "snapshot-%d-%d" % (time.time(), os.getpid()))
    os.makedirs(dest)
    hashes = {}
    for n in sorted(os.listdir(bin_dir)):
        p = os.path.join(bin_dir, n)
        if os.path.isfile(p):
            shutil.copyfile(p, os.path.join(dest, n))
            hashes[n] = sha(os.path.join(dest, n))
    return dest, hashes


def load(bin_dir, name):
    loader = importlib.machinery.SourceFileLoader("vw_" + name.replace("-", "_"), os.path.join(bin_dir, "vorwatch-" + name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


_MODS = {}


def mods(bin_dir):
    if bin_dir not in _MODS:
        cr, more = load(bin_dir, "coderules"), load(bin_dir, "coderules-more")
        for m in (cr, more):
            if m.self_test():
                sys.exit("Vorwatch self-test failed: " + m.self_test())
        _MODS[bin_dir] = (cr, more)
    return _MODS[bin_dir]


def scan(args):
    """([(relative file, line, category, tier)], files that failed) for one folder"""
    bin_dir, root, taint = args
    cr, more = mods(bin_dir)
    readers, found, errors, texts = {}, [], 0, {}
    for base, dirs, names in os.walk(root):
        dirs.sort()
        for name in sorted(names):
            ext = os.path.splitext(name.lower())[1]
            lang = more.LANGS.get(ext)
            if not (lang or ext == ".py"):
                continue
            path = os.path.join(base, name)
            text = read(path)
            if len(text) > 600000:
                continue
            try:
                if ext == ".py":
                    if cr.worth_reading(path, text):
                        found += [(path, line, rule, str(detail)) for rule, detail, line in cr.check_file(path, text)]
                    continue
                lines = more.scan_text(text, lang, [])
                if lang in more.FOLLOWERS:
                    n = more.FOLLOWERS[lang][0]
                    if n not in readers:
                        readers[n] = more.Followed(n)
                        if readers[n].problem:
                            sys.exit("Vorwatch self-test failed: " + readers[n].problem)
                    found += [(w, line, rule, lang) for w, line, rule, _ in readers[n].raw(root, path, text, lines)]
                else:
                    found += [(path, line, rule, lang) for rule, line in lines]
            except Exception:
                errors += 1
    if taint:
        seen = {(os.path.normcase(f), n, r) for f, n, r, _ in found}
        follower = load(bin_dir, "taint")
        hits, problems, _ = follower.scan(root, os.path.join(bin_dir, "vorwatch-coderules"), 900)
        errors += len(problems)
        for path, n, rule, _ in hits:
            path = path if os.path.isabs(path) else os.path.join(root, path)
            if (os.path.normcase(path), n, rule) not in seen:
                found.append((path, n, rule, "taint"))
    out = []
    for path, line, rule, detail in found:
        if path not in texts:
            texts[path] = read(path).split("\n")
        out.append((os.path.relpath(path, root).replace("\\", "/"), line, category(rule, detail),
                    cr.tier(path, line, "%s through another function" % follower.TAINT[rule][1] if detail == "taint" and rule in follower.TAINT
                            else "x [x-%s]" % rule, texts[path])))
    return out, errors


GROUPS = {"cmdi": (78, 77, 88), "codeinj": (94, 95), "sqli": (89, 564, 943), "pathtraver": (22, 23, 35, 36, 73), "xss": (79, 80, 81, 83),
          "ldapi": (90,), "xpathi": (643, 91), "redirect": (601,), "deser": (502,), "xxe": (611, 776), "ssrf": (918,), "header": (113,),
          "hash": (328, 916), "crypto": (327, 326), "weakrand": (330, 338), "securecookie": (614, 1004), "trustbound": (501,),
          "cleartext": (319,), "buffer": (120, 121, 122, 124, 126, 127, 242, 676, 787, 805, 125), "format": (134,),
          "intoverflow": (190, 191), "memfree": (416, 415), "null": (476,), "divzero": (369,), "tls": (295,)}
CWECAT = {c: k for k, v in GROUPS.items() for c in v}
RULES = {"command": "cmdi", "injection": "cmdi", "sql": "sqli", "sqli": "sqli", "nosqli": "sqli", "code": "codeinj", "ssti": "codeinj",
         "unsafe-load": "deser", "deserialization": "deser", "unsafe-config": "deser", "include": "pathtraver", "file": "pathtraver",
         "unsafe-call": "buffer", "pathtraver-call-maybe": "pathtraver", "nullderef": "null"}


def category(rule, detail):
    if rule == "injection" and detail in ("eval", "exec"):
        return "codeinj"
    return RULES.get(rule, rule)


# ---------------------------------------------------------------- scoring

def rates(units):
    """units: (category, is a real weakness, half 0=development 1=held-out, reported)"""
    out = {}
    for name, half in (("development", 0), ("held-out", 1), ("all", None)):
        c = collections.defaultdict(collections.Counter)
        for cat, real, h, hit in units:
            if half is None or h == half:
                c[cat][("T" if real == hit else "F") + ("P" if hit else "N")] += 1
        per = {}
        for cat, k in sorted(c.items()):
            tpr = 100.0 * k["TP"] / max(1, k["TP"] + k["FN"])
            fpr = 100.0 * k["FP"] / max(1, k["FP"] + k["TN"])
            per[cat] = {"tpr": tpr, "fpr": fpr, "score": tpr - fpr, "TP": k["TP"], "FP": k["FP"], "TN": k["TN"], "FN": k["FN"]}
        tpr = sum(v["tpr"] for v in per.values()) / max(1, len(per))
        fpr = sum(v["fpr"] for v in per.values()) / max(1, len(per))
        out[name] = {"tpr": tpr, "fpr": fpr, "score": tpr - fpr, "categories": per,
                     **{x: sum(v[x] for v in per.values()) for x in ("TP", "FP", "TN", "FN")}}
    return out


def owasp(key, a, bin_dir):
    root = repo(key, a.data, a.src)
    python = key == "owasp-python"
    testcode = os.path.join(root, "testcode" if python else "src/main/java/org/owasp/benchmark/testcode")
    ext = ".py" if python else ".java"
    expected = [r for r in csv.reader(open(os.path.join(root, "expectedresults-%s.csv" % ("0.1" if python else "1.2"))))
                if not r[0].startswith("#")]
    start = time.perf_counter()
    found, errors = scan((bin_dir, testcode, python))
    seconds = time.perf_counter() - start

    def score(finds):
        hits = collections.defaultdict(set)
        for f, _, cat, _ in finds:
            hits[f.rsplit("/", 1)[-1][:-len(ext)]].add(cat)
        # the answer file says "deserialization" where the findings say "deser"
        return rates([(r[1], r[2] == "true", int(r[0][-5:]) % 2, category(r[1], "") in hits[r[0]]) for r in expected])

    tools = {"Vorwatch default": score([f for f in found if f[3] == "default"]), "Vorwatch with --extra-tier": score(found)}
    return {"cases": len(expected), "tools": tools, "errors": errors, "seconds": seconds}


def masked(t):
    """blank comments and string contents, keeping length and line breaks"""
    pat = r'//[^\n]*|/\*.*?(?:\*/|$)|@"(?:""|[^"])*"|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\''
    return re.sub(pat, lambda m: re.sub(r"[^\n]", " ", m.group(0)), t, flags=re.S)


def functions(text, name):
    """[(first line, last line, 'bad'|'good')] for C, C++, Java, C#"""
    m_ = masked(text)
    fm = re.search(r"_(bad|good\w*)\.\w+$", name)
    default = None if not fm else ("bad" if fm.group(1) == "bad" else "good")
    stack, out = [], []
    for m in re.finditer(r"[{}]", m_):
        if m.group() == "{":
            head_at = max(m_.rfind(c, 0, m.start()) for c in ";{}") + 1
            h = re.search(r"(~?\w+)\s*\([^()]*(?:\([^()]*\)[^()]*)*\)\s*(?:throws[\w.,\s]+|const|override)?\s*$", m_[head_at:m.start()])
            fn = h.group(1) if h and h.group(1) not in ("if", "for", "while", "switch", "catch", "using", "lock", "synchronized", "foreach") else None
            stack.append((fn, head_at))
        elif stack:
            fn, start = stack.pop()
            if fn:
                low = fn.lower()
                kind = "bad" if "bad" in low else "good" if "good" in low else default
                if kind:
                    out.append((text.count("\n", 0, start) + 1, text.count("\n", 0, m.end()) + 1, kind))
    return out


def juliet(key, a, bin_dir):
    root, cases = juliet_source(key, a.data, a.src)
    dirs = sorted({c[0] for c in cases})
    start = time.perf_counter()
    found, errors = collections.defaultdict(list), 0
    with ProcessPoolExecutor(a.jobs) as ex:
        for cwe, (finds, e) in zip(dirs, ex.map(scan, [(bin_dir, os.path.join(root, "CWE%d" % c), False) for c in dirs])):
            errors += e
            for f, line, cat, tier in finds:
                found["CWE%d/%s" % (cwe, f)].append((line, cat, tier))
    seconds = time.perf_counter() - start
    units = {"Vorwatch default": [], "Vorwatch with --extra-tier": []}
    spans = {}
    for (cwe, cid), files in sorted(cases.items()):
        want = CWECAT[cwe]
        half = juliet_half(cid)
        got = {t: set() for t in units}
        for f in files:
            for line, cat, tier in found.get(f, ()):
                if cat != want:
                    continue
                if f not in spans:
                    spans[f] = functions(read(os.path.join(root, f)), f)
                inside = sorted((b - x, kind) for x, b, kind in spans[f] if x <= line <= b)
                if inside:
                    got["Vorwatch with --extra-tier"].add(inside[0][1])
                    if tier == "default":
                        got["Vorwatch default"].add(inside[0][1])
        for tool in units:
            units[tool].append((want, True, half, "bad" in got[tool]))
            units[tool].append((want, False, half, "good" in got[tool]))
    return {"cases": len(cases), "tools": {t: rates(u) for t, u in units.items()}, "errors": errors, "seconds": seconds}


# ---------------------------------------------------------------- dependency reading

def trivy_exe(a):
    if a.trivy:
        return a.trivy
    s = SOURCES["trivy"]["windows" if os.name == "nt" else "linux"]
    archive = download(s["url"], s["sha256"], os.path.join(a.data, "zips", s["url"].rsplit("/", 1)[-1]))
    dest = os.path.join(a.data, "trivy")
    os.makedirs(dest, exist_ok=True)
    name = "trivy.exe" if os.name == "nt" else "trivy"
    if os.name == "nt":
        zipfile.ZipFile(archive).extract(name, dest)
    else:
        with tarfile.open(archive) as t:
            with open(os.path.join(dest, name), "wb") as f:
                f.write(t.extractfile(name).read())
        os.chmod(os.path.join(dest, name), 0o755)
    return os.path.join(dest, name)


def deps(a, bin_dir):
    exe = trivy_exe(a)
    env = dict(os.environ, TRIVY_DISABLE_TELEMETRY="true")
    version = subprocess.run([exe, "--version"], capture_output=True, text=True, env=env).stdout.split("\n")[0].replace("Version:", "").strip()
    if version != SOURCES["trivy"]["version"]:
        sys.exit("need Trivy %s, got %s" % (SOURCES["trivy"]["version"], version))
    lib = load(bin_dir, "libscan")
    rows = []
    for key in ("django", "kafka", "curl", "efcore", "nest"):
        root = repo(key, a.data, os.path.join(a.src, key) if a.src else None)
        lib.ROOTS, lib.DEPTH = [root], 30
        start, packages, failed = time.perf_counter(), {}, 0
        stdout, sys.stdout = sys.stdout, open(os.devnull, "w")
        try:
            for p in lib.walk_lockfiles():
                try:
                    packages.update(lib.PARSERS[os.path.basename(p)](p))
                except Exception:
                    failed += 1
        finally:
            sys.stdout.close()
            sys.stdout = stdout
        ours_s = time.perf_counter() - start
        mine = {(n.lower(), v.lstrip("v")) for _, n, v in packages}
        out = os.path.join(a.data, "trivy-%s.json" % key)
        subprocess.run([exe, "--cache-dir", os.path.join(a.data, "trivy-cache"), "fs", "--quiet", "--offline-scan", "--include-dev-deps",
                        "--skip-version-check", "--format", "cyclonedx", "--output", out, root], env=env, check=True)
        theirs = set()
        for c in json.load(open(out, encoding="utf-8")).get("components") or []:
            purl = c.get("purl", "")
            if not purl:
                continue
            name = c["name"]
            if c.get("group"):
                name = c["group"] + (":" if purl.startswith("pkg:maven/") else "/") + name
            theirs.add((name.lower(), c.get("version", "").lstrip("v")))
        rows.append({"project": key, "vorwatch": len(mine), "trivy": len(theirs), "both": len(mine & theirs),
                     "vorwatch_s": ours_s, "parse_errors": failed})
    return {"rows": rows}


# ---------------------------------------------------------------- report

TITLES = {"owasp-python": "OWASP BenchmarkPython 0.1", "owasp-java": "OWASP BenchmarkJava 1.2", "juliet-java": "NIST Juliet 1.3 Java",
          "juliet-c": "NIST Juliet 1.3 C/C++", "juliet-cs": "NIST Juliet 1.3 C#", "deps": "Dependency package reading"}


def machine():
    cpu = platform.processor()
    if os.path.exists("/proc/cpuinfo"):
        cpu = next((l.split(":", 1)[1].strip() for l in read("/proc/cpuinfo").split("\n") if l.startswith("model name")), cpu)
    return "%s %s, %s, %d logical CPUs" % (platform.system(), platform.release(), cpu, os.cpu_count())


def report():
    runs = {}
    for key in TITLES:
        p = os.path.join(RESULTS, key + ".json")
        if os.path.exists(p):
            runs[key] = json.load(open(p, encoding="utf-8"))
    out = ["# Vorwatch benchmark results", "", "Written by `bench.py`. Method, limits and licences: `METHOD.md`.", "",
           "**None of the five accuracy benchmarks is independent: Vorwatch's rules were tuned on all of them.** "
           "The held-out half shares code patterns with the development half (Juliet keeps the flow variants of one "
           "template in one half).", "",
           "Score = true positive rate minus false positive rate, averaged over categories, in points.", "",
           "## Summary", "", "| benchmark | tool | development | held-out | all | all: caught | all: false alarms |",
           "|---|---|--:|--:|--:|--:|--:|"]
    for key, r in runs.items():
        for tool, t in r.get("tools", {}).items():
            out.append("| %s | %s | %.1f | %.1f | %.1f | %.1f%% | %.1f%% |" % (TITLES[key], tool, t["development"]["score"],
                       t["held-out"]["score"], t["all"]["score"], t["all"]["tpr"], t["all"]["fpr"]))
    out += ["", "## Where Vorwatch loses", "", "Categories scoring under 90 on all cases, with `--extra-tier` / default.", ""]
    for key, r in runs.items():
        if "tools" not in r:
            continue
        extra = r["tools"]["Vorwatch with --extra-tier"]["all"]["categories"]
        default = r["tools"]["Vorwatch default"]["all"]["categories"]
        low = ["%s %.0f / %.0f" % (c, v["score"], default[c]["score"]) for c, v in extra.items() if default[c]["score"] < 90]
        out.append("- %s: %s" % (TITLES[key], "; ".join(low) or "none"))
    for row in runs.get("deps", {}).get("rows", []):
        if row["both"] < row["trivy"]:
            out.append("- Dependencies, %s: %d of %d packages Trivy lists were not read." % (row["project"], row["trivy"] - row["both"], row["trivy"]))
    for key, r in runs.items():
        out += ["", "## " + TITLES[key], "", "Run %s. %s. Python %s. Vorwatch %s, code digest `%s`." % (
            r["date"], r["machine"], r["python"], r["vorwatch_version"], r["code_digest"][:16])]
        if key == "deps":
            out += ["", "Reference list: Trivy %s. Counts of name and version pairs; this is not advisory accuracy." % SOURCES["trivy"]["version"], "",
                    "| project | read by Vorwatch | in reference list | in both | Vorwatch s |", "|---|--:|--:|--:|--:|"]
            out += ["| %(project)s | %(vorwatch)d | %(trivy)d | %(both)d | %(vorwatch_s).1f |" % x for x in r["rows"]]
            continue
        out += ["", "%d cases. Vorwatch scan %.0f s. Files or problems skipped: %d." % (r["cases"], r["seconds"], r["errors"]), ""]
        names = list(r["tools"])
        out += ["| category (all cases: caught % / false alarms %) | " + " | ".join(names) + " |", "|---|" + "--:|" * len(names)]
        for c in r["tools"][names[0]]["all"]["categories"]:
            out.append("| %s | " % c + " | ".join("%.1f / %.1f" % (lambda v: (v["tpr"], v["fpr"]))(r["tools"][n]["all"]["categories"].get(
                c, {"tpr": 0, "fpr": 0})) for n in names) + " |")
    engine = [{n: h for n, h in r["code_sha256"].items() if ENGINE.search(n)} for r in runs.values()]
    names = sorted({n for e in engine for n in e})
    changed = [n for n in names if len({e.get(n) for e in engine}) > 1]
    out += ["", "## Code measured", "", "The code digest covers all of `package/bin`; it differs when any file there changes.",
            "The scanning files are the same in every run." if not changed else "**Scanning files differ between runs: %s.**" % ", ".join(changed),
            "", "| scanning file | SHA-256 |", "|---|---|"]
    out += ["| %s | `%s` |" % (n, " / ".join(sorted({e.get(n, "absent") for e in engine}))) for n in names] + [""]
    with open(os.path.join(HERE, "RESULTS.md"), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(out))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("benchmark", choices=list(TITLES) + ["report"])
    p.add_argument("--data", default=os.path.join(HERE, "data"), help="where sources and tools are kept")
    p.add_argument("--src", help="use an existing copy (it is still checked); for deps, the folder holding the five projects")
    p.add_argument("--vorwatch", default=os.path.join(HERE, "..", "bin"), help="Vorwatch bin folder")
    p.add_argument("--trivy", help="existing Trivy executable of the pinned version")
    p.add_argument("--jobs", type=int, default=4)
    a = p.parse_args()
    if a.benchmark == "report":
        return report()
    a.data = os.path.abspath(a.data)
    tmp = os.path.join(a.data, "tmp")
    os.makedirs(tmp, exist_ok=True)
    os.environ["TMP"] = os.environ["TEMP"] = os.environ["TMPDIR"] = tmp
    bin_dir, hashes = snapshot(a.data, a.vorwatch)
    try:
        key = a.benchmark
        r = deps(a, bin_dir) if key == "deps" else (owasp if key.startswith("owasp") else juliet)(key, a, bin_dir)
    finally:
        shutil.rmtree(bin_dir, ignore_errors=True)
    version = json.load(open(os.path.join(a.vorwatch, "..", "package.json"), encoding="utf-8"))["version"]
    r.update(date=datetime.date.today().isoformat(), machine=machine(), python=platform.python_version(), vorwatch_version=version,
             code_digest=hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest(), code_sha256=hashes)
    os.makedirs(RESULTS, exist_ok=True)
    with open(os.path.join(RESULTS, key + ".json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(r, f, indent=1, sort_keys=True)
    report()
    for tool, t in r.get("tools", {}).items():
        print("%s: development %.1f, held-out %.1f, all %.1f" % (tool, t["development"]["score"], t["held-out"]["score"], t["all"]["score"]))
    for row in r.get("rows", []):
        print(row)


if __name__ == "__main__":
    main()
