"""How often reach gets the affected functions from a fix commit, on a random sample of real public advisories.

    python -I fixcommits.py DATA_DIR [--sample 80] [--seed 1] [--eco PyPI npm] [--vorwatch ../bin]

Fetches into DATA_DIR: the OSV.dev dump of each ecosystem, the newest affected release of each sampled package, and the fix commits
reach itself asks for (the service fix-commits, switched on for this run only, with its own config and ledger in DATA_DIR).
Package files are unpacked (source files only) and read, never installed, imported or run. An advisory counts once: GHSA before
PYSEC. Left out: withdrawn, malware (MAL-), and advisories that list functions. "Found" means at least one function of the installed
release was matched with a fix commit. It does not mean the functions are the right or the only ones.
"""
import argparse
import collections
import importlib.machinery
import importlib.util
import io
import json
import os
import random
import re
import sys
import tarfile
import urllib.parse
import urllib.request
import zipfile

sys.dont_write_bytecode = True
DUMP = "https://osv-vulnerabilities.storage.googleapis.com/%s/all.zip"
MOST = 40 * 1024 * 1024
SOURCE = (".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte")
COMMITTED = "changed by the fix commit"


def fetch(url, most=MOST):
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "vorwatch"}), timeout=90) as r:
        data = r.read(most + 1)
    if len(data) > most:
        raise ValueError("larger than %d MB" % (most >> 20))
    return data


def helper(folder, name):
    loader = importlib.machinery.SourceFileLoader("fc_" + name.replace("-", "_"), os.path.join(folder, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


def put(root, path, data):
    """one file of an archive, only below root, only source and package data"""
    full = os.path.normpath(os.path.join(root, path))
    if not full.startswith(os.path.normpath(root) + os.sep) or len(full) > 250 or re.search(r'[<>:"|?*\x00]', path):
        return
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "wb") as f:
        f.write(data)


def members(data, url):
    if url.endswith((".whl", ".zip")):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for i in z.infolist():
                if not i.is_dir() and i.file_size < 2 * 1024 * 1024:
                    yield i.filename, lambda i=i: z.read(i)
    else:
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            for i in t:
                if i.isfile() and i.size < 2 * 1024 * 1024:
                    yield i.name, lambda i=i: t.extractfile(i).read()


def key(version):
    return tuple((0, int(x)) if x.isdigit() else (-1, x) for x in re.findall(r"\d+|[a-z]+", version.lower())) + ((0, 0),)


def affected_versions(entry, known):
    """the releases in known that the entry says are affected, oldest first"""
    listed = set(entry.get("versions") or []) & set(known)
    for r in entry.get("ranges") or []:
        if r.get("type") not in ("SEMVER", "ECOSYSTEM"):
            continue
        low = None
        for e in r.get("events") or []:
            if "introduced" in e:
                low = e["introduced"]
            elif low is not None and ("fixed" in e or "last_affected" in e):
                end = e.get("fixed") or e["last_affected"]
                listed |= {v for v in known if (low == "0" or key(v) >= key(low))
                           and (key(v) < key(end) if "fixed" in e else key(v) <= key(end))}
                low = None
        if low is not None:
            listed |= {v for v in known if low == "0" or key(v) >= key(low)}
    return sorted(listed, key=key)


def install(eco, name, entry, proj):
    """unpack the newest affected release the way pip or npm lays it out; the version"""
    if eco == "PyPI":
        info = json.loads(fetch("https://pypi.org/pypi/%s/json" % urllib.parse.quote(name)))
        have = [v for v, files in info["releases"].items() if files and not re.search(r"[a-z]", v)]
        version = affected_versions(entry, have)[-1]
        files = info["releases"][version]
        pick = sorted(files, key=lambda f: (f["packagetype"] != "bdist_wheel", "none-any" not in f["filename"], f["size"]))[0]
        site = os.path.join(proj, ".venv", "Lib", "site-packages")
        put(proj, ".venv/pyvenv.cfg", b"home = x\n")
        listing, wheel = [], pick["filename"].endswith(".whl")
        for path, read in members(fetch(pick["url"]), pick["filename"]):
            if not wheel:       # an sdist: drop the top folder, and src/ or lib/ below it
                path = re.sub(r"^[^/]+/(?:(?:src|lib3?)/)?", "", path)
            if path.endswith(".py") and not path.startswith(("test", "docs/", "example")) and path != "setup.py":
                put(site, path, read())
                listing.append(path + ",,")
        put(site, "%s-%s.dist-info/RECORD" % (name.replace("-", "_"), version), "\n".join(listing).encode())
    else:
        info = json.loads(fetch("https://registry.npmjs.org/%s" % urllib.parse.quote(name, safe="@")))
        have = [v for v in info["versions"] if "-" not in v]
        version = affected_versions(entry, have)[-1]
        url = info["versions"][version]["dist"]["tarball"]
        if not url.startswith("https://registry.npmjs.org/"):
            raise ValueError("tarball elsewhere")
        root = os.path.join(proj, "node_modules", *name.split("/"))
        for path, read in members(fetch(url), url):
            path = path.split("/", 1)[-1]
            if path.endswith(SOURCE) or path == "package.json":
                put(root, path, read())
    put(proj, "app.py" if eco == "PyPI" else "app.js", b"\n")
    return version


def why(text):
    """one reason for every answer that did not use a commit"""
    for part in ("the advisory names no function and no fix commit", "no function of the installed version could be matched",
                 "too many to tell", "could not be read", "commits a run", "the fix commit is too large", "no Python source",
                 "not installed beside", "is installed, not this one"):
        if part in text:
            return part
    return text[:80]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("data")
    ap.add_argument("--sample", type=int, default=80)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--eco", nargs="+", default=["PyPI", "npm"], choices=["PyPI", "npm"])
    ap.add_argument("--vorwatch", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin"))
    a = ap.parse_args()
    data = os.path.abspath(a.data)
    os.makedirs(data, exist_ok=True)
    conf = os.path.join(data, "cloud.conf")
    with open(conf, "w") as f:
        f.write("VORWATCH_CLOUD_FIX_COMMITS=on\n")
    os.environ.update(VORWATCH_CLOUD_CONF=conf, VORWATCH_CLOUD_LEDGER=os.path.join(data, "outbound.jsonl"),
                      VORWATCH_LIB_CACHE=os.path.join(data, "cache.json"), VORWATCH_FIX_DIR=os.path.join(data, "patches"))
    os.environ.pop("VORWATCH_OSV_DB", None)
    libscan, graphs = helper(a.vorwatch, "vorwatch-libscan"), helper(a.vorwatch, "vorwatch-callgraph")
    reach = graphs.Reach(libscan)
    result = {"seed": a.seed, "ecosystems": {}}
    for eco in a.eco:
        dump = os.path.join(data, eco + ".zip")
        if not os.path.isfile(dump):
            with open(dump, "wb") as f:
                f.write(fetch(DUMP % eco, 600 * 1024 * 1024))
        records = []
        with zipfile.ZipFile(dump) as z:
            for n in sorted(z.namelist()):
                if n.startswith(("GHSA-", "PYSEC-")):
                    records.append(json.loads(z.read(n)))
        pool, seen = [], set()
        for r in sorted(records, key=lambda r: (not r["id"].startswith("GHSA-"), r["id"])):
            ids = {r["id"], *(r.get("aliases") or [])}
            entries = [x for x in r.get("affected") or [] if (x.get("package") or {}).get("ecosystem") == eco]
            if r.get("withdrawn") or ids & seen or not entries or any(i.startswith("MAL-") for i in ids) \
                    or any(libscan_lists(x) for x in entries):
                continue
            seen |= ids
            pool.append((r, entries[0]))
        random.Random(a.seed).shuffle(pool)
        rows, skipped = [], collections.Counter()
        for r, entry in pool:
            if len(rows) >= a.sample:
                break
            name = entry["package"]["name"]
            proj = os.path.join(data, "p", eco, r["id"])
            done = os.path.join(proj, "version.txt")
            try:
                if os.path.isfile(done):
                    with open(done) as f:
                        version = f.read()
                else:
                    version = install(eco, name, entry, proj)
                    put(proj, "version.txt", version.encode())
            except Exception as e:      # no release to unpack: says nothing about commits
                skipped[type(e).__name__] += 1
                continue
            reach.graphs.clear()
            reach.fixes.asked = 0
            own = bool(graphs.fix_links(r))
            try:
                state, text = reach.answer(eco, proj, name, version, r, [])
            except Exception as e:
                state, text = "unknown", "error %s" % type(e).__name__
            found = COMMITTED in text or text.startswith("the fix commit changes")
            rows.append({"id": r["id"], "package": name, "version": version, "own_link": own, "state": state,
                         "found": found and COMMITTED in text, "text": text[:300]})
            print(eco, len(rows), r["id"], name, version, state, text[:110], flush=True)
        reasons = collections.Counter(why(x["text"]) for x in rows if not x["found"])
        result["ecosystems"][eco] = {"pool": len(pool), "sampled": len(rows), "no_release_unpacked": sum(skipped.values()),
                                     "own_commit_or_pull_link": sum(x["own_link"] for x in rows),
                                     "found": sum(x["found"] for x in rows), "reasons_not_found": dict(reasons.most_common()),
                                     "rows": rows}
    with open(os.path.join(data, "fixcommits.json"), "w") as f:
        json.dump(result, f, indent=1)
    for eco, x in result["ecosystems"].items():
        print(eco, {k: v for k, v in x.items() if k != "rows"})


def libscan_lists(entry):
    spec = entry.get("ecosystem_specific") or {}
    return bool(spec.get("imports") or spec.get("affected_functions") or spec.get("functions")
                or (entry.get("database_specific") or {}).get("functions"))


if __name__ == "__main__":
    main()
