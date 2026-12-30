"""vorwatch-reach: more ways to learn affected functions (advisory text kept, Ruby classes, prose names, commits named
in the text); invented packages, no network"""
import importlib.machinery
import importlib.util
import json
import os
import sys
import tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def module(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(m)
    return m


reach, graph = module("vorwatch-reach"), module("vorwatch-callgraph")
bad = []


def check(what, ok):
    if not ok:
        bad.append(what)


def guesses(text, name="zorblib"):
    return reach.guessed_functions({"details": text}, name)


check("prose Class.method", "FileNameUtils.normalize" in guesses("When FileNameUtils.normalize gets bad input"))
check("prose constant", "Zorb::Directory" in guesses("Zorb::Directory puts the root into a pattern"))
check("prose named", "parse_part" in guesses("the parse_part method is slow"))
check("prose words", guesses("Node.js and GitHub.com: the affected function. See README.md") == [])
check("prose advised", guesses("Please use Zorb::Safer instead.") == [])


class Code:
    def __init__(self, text):
        self.texts = [text]


hit = reach.by_name_guess
check("rb class used", hit(Code("use Zorb::Static, urls: ['/css']"), ["Zorb::Static"], True) == ["Zorb::Static"])
check("rb other class", hit(Code("use Zorb::StaticFiles\nZorb::Static::Other"), ["Zorb::Static"], True) == [])
check("rb error class", hit(Code("rescue Zorb::LimitError"), ["Zorb::LimitError"], True) == [])
check("not ruby", hit(Code("x: Zorb::Static"), ["Zorb::Static"]) == [])

SHA = "a" * 40
URL = "https://github.com/acme/zorb/commit/" + SHA
links = graph.text_links
check("text url", [u for _, u in links({"details": "Patched in %s." % URL})] == [URL + ".patch"])
check("text introduced", links({"details": "Introduced in %s." % URL}) == [])
repo = [{"type": "PACKAGE", "url": "https://github.com/acme/zorb"}]
check("text hash", [u for _, u in links({"details": "Fixed in commit `abc1234`.", "references": repo})]
      == ["https://github.com/acme/zorb/commit/abc1234.patch"])
check("text hash, no repo", links({"details": "Fixed in commit abc1234."}) == [])
check("text hash, not a fix", links({"details": "Broken since commit abc1234.", "references": repo}) == [])


class Lib:
    CACHE = os.path.join(tempfile.gettempdir(), "unused.json")


got, why = graph.Fixes(Lib).links({"details": "Fixed by " + URL})
check("text links are not the listed fix", got and "advisory text" in why)
own = {"references": [{"type": "FIX", "url": URL}], "details": "Fixed by https://github.com/acme/zorb/commit/" + "b" * 40}
check("own commit wins", graph.Fixes(Lib).links(own) == (graph.fix_links(own), False))

# the scan's cache must keep the words the reach check reads (OSV.dev is stood in for)
import contextlib
import io
with tempfile.TemporaryDirectory() as top:
    bom = os.path.join(top, "bom.json")
    with open(bom, "w") as f:
        json.dump({"bomFormat": "CycloneDX", "specVersion": "1.5",
                   "components": [{"type": "library", "name": "zorblib", "version": "1.0", "purl": "pkg:pypi/zorblib@1.0"}]}, f)
    os.environ.update(VORWATCH_LIB_CACHE=os.path.join(top, "c.json"), VORWATCH_LIB_ROOTS=top, VORWATCH_DIR=top,
                      VORWATCH_CONFIG=os.path.join(top, "none"), VORWATCH_CLOUD_LEDGER=os.path.join(top, "l.jsonl"))
    for key in ("VORWATCH_OSV_DB", "VORWATCH_OFFLINE"):
        os.environ.pop(key, None)
    scan = module("vorwatch-libscan")
    record = {"id": "X", "summary": "s", "details": "d" * 30000, "affected": []}
    scan.post = lambda path, body, **kw: {"vulns": [{"id": "X"}], "results": [{"vulns": [{"id": "X"}]} for _ in body.get("queries", [])]}
    scan.get = lambda path, **kw: dict(record)
    sys.argv = ["vorwatch-libscan", "--sbom", bom]
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        scan.main()
    kept = json.load(open(os.path.join(top, "c.json")))["X"]
    check("cache keeps words", kept.get("summary") == "s" and len(kept.get("details", "")) == 20000)

print("\n".join(bad) if bad else "ok")
sys.exit(1 if bad else 0)
