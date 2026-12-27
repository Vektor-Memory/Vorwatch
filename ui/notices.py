#!/usr/bin/env python3
"""python3 ui/notices.py TARGET OUT.txt  - the licence texts of everything linked into vorwatch-ui for one Rust target.

Reads the crate sources cargo already fetched. Stops when a licence is not on the list below or a crate carries no text."""
import html
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
KNOWN = {"MIT", "MIT-0", "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "ISC", "BSD-2-Clause", "BSD-3-Clause", "Zlib", "Unicode-3.0",
         "Unlicense", "0BSD", "CC0-1.0", "BSL-1.0", "MPL-2.0", "CDLA-Permissive-2.0"}
NAMED = re.compile(r"(?i)^(?:licen[cs]e|copying|copyright|notice|unlicense)(?:[-_.].*)?$")


def read(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read().replace("\r\n", "\n").strip()


def texts(folder):
    out = []
    for base, dirs, files in os.walk(folder):
        dirs.sort()
        out += [os.path.join(base, f) for f in sorted(files) if NAMED.match(f) and not f.endswith((".rs", ".py", ".c", ".h"))]
    return out


def main(target, out):
    meta = json.loads(subprocess.run(["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", target],
                                     cwd=HERE, stdout=subprocess.PIPE, check=True).stdout)
    packages, nodes = {p["id"]: p for p in meta["packages"]}, {n["id"]: n for n in meta["resolve"]["nodes"]}
    todo, linked = [meta["resolve"]["root"]], set()
    while todo:
        at = todo.pop()
        if at not in linked:
            linked.add(at)
            todo += [d["pkg"] for d in nodes[at]["deps"] if any(k["kind"] is None for k in d["dep_kinds"])]
    linked.discard(meta["resolve"]["root"])
    head, body, wrong, shown = [], [], [], {}
    for p in sorted((packages[i] for i in linked), key=lambda p: (p["name"], p["version"])):
        name, licence = "%s %s" % (p["name"], p["version"]), p.get("license") or ""
        parts = [x.strip(" ()") for x in re.split(r"\bAND\b|\bOR\b|/", licence)]
        found = texts(os.path.dirname(p["manifest_path"]))
        if not licence or any(x not in KNOWN for x in parts):
            wrong.append("%s: licence %r is not on the list" % (name, licence))
        if not found:
            wrong.append("%s: no licence text in its source" % name)
        head.append("%s  (%s)  https://crates.io/crates/%s/%s" % (name, licence, p["name"], p["version"]))
        for path in found:
            text = read(path)
            where = "%s: %s" % (name, os.path.relpath(path, os.path.dirname(p["manifest_path"])).replace(os.sep, "/"))
            if text in shown:
                body.append("---- %s\nsame text as %s\n" % (where, shown[text]))
            else:
                shown[text] = where
                body.append("---- %s\n%s\n" % (where, text))
    root = subprocess.run(["rustc", "--print", "sysroot"], cwd=HERE, stdout=subprocess.PIPE, check=True, text=True).stdout.strip()
    docs = os.path.join(root, "share", "doc", "rust")
    rust = ["COPYRIGHT-library.html"] + ["licenses/%s.txt" % n for n in ("MIT", "Apache-2.0", "LLVM-exception", "BSD-2-Clause", "ISC", "Unicode-3.0")]
    lost = [f for f in rust if not os.path.isfile(os.path.join(docs, f))]
    if lost:
        wrong.append("the Rust standard library's licence texts are not in %s: %s" % (docs, ", ".join(lost)))
    else:
        for f in rust:
            text = read(os.path.join(docs, f))
            if f.endswith(".html"):
                text = re.sub(r"\n\s*\n+", "\n", html.unescape(re.sub(r"<[^>]*>", "", re.sub(r"(?s)<style.*?</style>", "", text))))
            body.append("---- Rust standard library: %s\n%s\n" % (f, text.strip()))
    if target.endswith("musl"):
        musl = "/usr/share/doc/musl-dev/copyright"
        if os.path.isfile(musl):
            head.append("musl libc  (MIT)  https://musl.libc.org")
            body.append("---- musl libc\n%s\n" % read(musl))
        else:
            wrong.append("musl's licence text is missing (install musl-tools)")
    if wrong:
        sys.exit("\n".join(wrong))
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write("Third-party software in vorwatch-ui (%s)\n\nvorwatch-ui itself is Apache-2.0, see LICENSE. It is linked with the crates below, unmodified; their\n"
                "source code is at the addresses given. The Rust standard library is linked too.\n\n%s\n\n%s" % (target, "\n".join(head), "\n".join(body)))
    print("%d crates, %d different texts" % (len(linked), len(shown)))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(*sys.argv[1:])
