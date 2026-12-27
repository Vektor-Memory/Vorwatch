"""Libraries copied into a project, and CVE records compared by version number. No network."""
import contextlib
import importlib.machinery
import importlib.util
import io
import os
import sys
import tempfile

sys.dont_write_bytecode = True
_l = importlib.machinery.SourceFileLoader("s", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-libscan"))
s = importlib.util.module_from_spec(importlib.util.spec_from_loader("s", _l))
_l.exec_module(s)
c = s._copied

for tag, want in (("v1.2.11", (1, 2, 11)), ("curl-8_4_0", (8, 4)), ("R_2_4_7", (2, 4, 7)), ("VER-2-13-1", (2, 13, 1)), ("1.3.0", (1, 3)),
                  ("libssh2-1.9.0", (1, 9)), ("pcre2-10.36", (10, 36)), ("v5.6.4-stable", (5, 6, 4)), ("version-3.40.1", (3, 40, 1)),
                  ("v1.3.0-rc1", None), ("2.0-beta.2", None), ("CVE-2016-1837", None), ("main", None), ("", None), ("7", None)):
    assert c.number(tag) == want, (tag, c.number(tag))

REPO = "https://github.com/o/lib"


def record(*events, vid="CVE-1", repo=REPO, **more):
    return dict({"id": vid, "affected": [{"ranges": [{"type": "GIT", "repo": repo, "events": [], "database_specific": {
        "extracted_events": list(events)}}]}]}, **more)


def ev(source, start=None, fixed=None, last=None, tag=None):
    out = {"source": source, "range": [{k: v} for k, v in (("introduced", start), ("fixed", fixed), ("last_affected", last)) if v]}
    return dict(out, original_tag=tag) if tag else out


# the shape of CVE-2023-4863: the version with the fix is given as the one affected version
wrong = record(ev("AFFECTED_FIELD", "1.3.2", last="1.3.2"), ev("REFERENCES_TAG", fixed="c" * 40, tag="v1.3.2"), vid="CVE-W")
assert [c.judge(wrong, REPO, v) for v in ("v1.2.4", "v1.3.1", "v1.3.2", "v1.4.0")] == [True, True, False, False]
# one affected version and another version with the fix is a plain record
plain = record(ev("CPE_STRING", "1.3.1", last="1.3.1"), ev("REFERENCES_TAG", fixed="c" * 40, tag="v1.3.2"))
assert [c.judge(plain, REPO, v) for v in ("1.3.0", "1.3.1", "1.3.2")] == [False, True, False]
ranged = record(ev("CPE_RANGE", "1.2.0", fixed="1.4.0"), ev("CPE_RANGE", "2.0.0", last="2.1.0"))
assert [c.judge(ranged, REPO.upper() + ".git", v) for v in ("1.1", "1.2.0", "1.3.9", "1.4", "2.1.0", "2.1.1")] == [False, True, True, False, True, False]
# a range NVD checked comes before one read from the text
both = record(ev("DESCRIPTION", "0", fixed="5.5.0"), ev("CPE_STRING", "5.3.0", last="5.3.0"))
assert [c.judge(both, REPO, v) for v in ("3.6.6", "5.3.0")] == [False, True]
for useless in (record(), record(ev("CPE_RANGE", "0", fixed="1.0-rc1")), record(ev("CPE_RANGE", "0", fixed="9"), repo="https://github.com/x/y"),
                {"id": "x"}, record({"range": ["x", None]})):
    assert c.judge(useless, REPO, "1.0") is None, useless
assert c.judge(ranged, REPO, "main") is None
# a record about a project that contains the library, tied to the library only by a link to its release
other = record(ev("REFERENCES_TAG", fixed="c" * 40, tag="v1.3.2"))
other["affected"].append(record(ev("CPE_RANGE", "0", last="2.219"), repo="https://github.com/x/wrapper")["affected"][0])
assert c.elsewhere(other, REPO) and not c.elsewhere(other, "https://github.com/x/wrapper") and not c.elsewhere(ranged, REPO) and not c.elsewhere(wrong, REPO)
assert s.fixed_of(wrong, "C/C++", REPO) == s.fixed_of(wrong, "CocoaPods", REPO) == "1.3.2"

# what a copied file says about itself
WEBP = "#define DEC_MAJ_VERSION 1\n#define DEC_MIN_VERSION 2\n#define DEC_REV_VERSION 4\n"
assert c.read_copy("vp8i_dec.h", WEBP) == ("C/C++", "libwebp", "1.2.4", "https://github.com/webmproject/libwebp", "v1.2.4")
assert c.read_copy("curlver.h", '#define LIBCURL_VERSION "8.4.0-DEV"\n')[2:] == ("8.4.0", "https://github.com/curl/curl", "curl-8_4_0")
assert "changed" in c.read_copy("zlib.h", '#define ZLIB_VERSION "1.2.11.zlib-ng"\n')      # a fork is never compared as the original
assert "changed" in c.read_copy("zlib.h", '#define ZLIB_VERSION "1.3.0.1-motley"\n')
assert c.read_copy("version.h", '#define APP_VERSION "1.2.3"\n') is None
assert c.read_copy("zlib.h", '/* ZLIB_VERSION "1.2.3" */\n#include <zlib.h>\n') is None
for name, text, want in (("jquery-3.4.1.min.js", "/*! jQuery v3.4.1 | (c) JS Foundation", ("npm", "jquery", "3.4.1")),
                         ("jquery.js", "/*!\n * jQuery JavaScript Library v1.12.4\n", ("npm", "jquery", "1.12.4")),
                         ("bootstrap.bundle.min.js", "/*!\n  * Bootstrap v4.3.1 (https", ("npm", "bootstrap", "4.3.1")),
                         ("vue.global.js", "/**\n* vue v3.4.19\n", ("npm", "vue", "3.4.19")),
                         ("moment.min.js", "//! moment.js\n//! version : 2.18.1\n", ("npm", "moment", "2.18.1"))):
    assert c.wanted("/app/static", name), name
    assert c.read_copy(name, text)[:3] == want, name
assert c.read_copy("jquery.js", "/*! jQuery v4.0.0-beta.2 |") is None
assert c.read_copy("jquery.js", "x" * 5000 + "jQuery v1.0.0") is None        # only the top of the file counts
assert c.read_copy("vue.js", "// needs Bootstrap v3.3.7") is None
for folder, name in (("/app/static", "jquery.cookie.js"), ("/app/static", "app.js"), ("/app", "vuex.js"), ("/app/node_modules/jquery/dist", "jquery.js"),
                     ("/app/venv/lib/site-packages/sphinx", "jquery.js"), ("/app/node_modules/x/deps", "zlib.h")):
    assert not c.wanted(folder, name), (folder, name)

# a whole scan
top = tempfile.mkdtemp(prefix="vwcopied-")
for path, text in (("ext/webp/src/dec/vp8i_dec.h", WEBP), ("ext/new/src/dec/vp8i_dec.h", WEBP.replace("MIN_VERSION 2", "MIN_VERSION 3").replace("REV_VERSION 4", "REV_VERSION 2")),
                   ("ext/ng/zlib.h", '#define ZLIB_VERSION "1.2.11.zlib-ng"\n'), ("static/jquery.min.js", "/*! jQuery v3.4.1 | (c)")):
    os.makedirs(os.path.dirname(os.path.join(top, path)), exist_ok=True)
    with open(os.path.join(top, path), "w") as f:
        f.write(text)
if hasattr(os, "mkfifo"):         # a named pipe under such a name is said, never opened
    os.mkfifo(os.path.join(top, "zlib.h"))
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        assert s.read_copies([os.path.join(top, "zlib.h")]) == {}
    assert "is not a file" in said.getvalue(), said.getvalue()
    os.remove(os.path.join(top, "zlib.h"))
WEB = "https://github.com/webmproject/libwebp"
sent, broken = [], []


def post(path, body, timeout=0):
    sent.append(body)
    if broken and (body.get("package") or {}).get("ecosystem") == "GIT":
        raise OSError("down")
    if path == "/querybatch":
        return {"results": [{"vulns": [{"id": "GHSA-j"}]} if q["package"]["name"] == "jquery" else {} for q in body["queries"]]}
    if body["package"]["name"] == "lodash":
        return {"vulns": [{"id": "x"}]}
    if body.get("version"):      # OSV itself only answers for the version with the fix
        return {"vulns": [{"id": "CVE-W"}]} if body["version"] == "v1.3.2" else {}
    if body.get("page_token"):
        return {"vulns": [record(ev("CPE_RANGE", "0", fixed="1.3.1"), vid="CVE-R", repo=WEB)]}
    return {"vulns": [dict(wrong, affected=[{"ranges": [dict(wrong["affected"][0]["ranges"][0], repo=WEB)]}]),
                      record(ev("CPE_RANGE", "0", fixed="9.0"), vid="CVE-GONE", repo=WEB, withdrawn="2026-01-01")], "next_page_token": "t"}


def scan():
    s._repo_ids.clear()
    s.REPO_RECORDS.clear()
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        s.main()
    return out.getvalue()


s.post, s.get = post, lambda path, timeout=0: {"id": path.rsplit("/", 1)[1]}
s.ROOTS, s.CACHE = [top], os.path.join(top, "cache.json")
os.environ["VORWATCH_PAR_NO_PIP"] = "1"
os.environ.pop("VORWATCH_OSV_DB", None)
argv, sys.argv = sys.argv, ["vorwatch-libscan"]
try:
    out = scan()
    found = {tuple(x.split("\t")[1:5]) + (x.split("\t")[6],) for x in out.splitlines() if x.startswith("FIND\t")}
    assert found == {("C/C++", "libwebp", "1.2.4", "CVE-W", "1.3.2"), ("C/C++", "libwebp", "1.2.4", "CVE-R", "1.3.1"),
                     ("npm", "jquery", "3.4.1", "GHSA-j", "no fix listed")}, out
    assert "2 of 2 copied libraries" in out and "zlib says 1.2.11.zlib-ng" in out and "OK\tcomplete" in out, out
    assert not any(top in str(b) for b in sent), "a path was sent"
    broken.append(1)
    out = scan()
    assert "ERR\t" in out and "0 of 2 copied libraries" in out and "C/C++\tlibwebp\t1.2.4\tCVE" not in out and "OK\tcomplete" not in out, out
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert s.copy_scan([("libwebp", "1.2.4", "x"), ("libwebp", "1.3.2", "y")], True, False) == []
    assert "2 copied libraries listed but not checked" in out.getvalue(), out.getvalue()
finally:
    sys.argv = argv
print("ok  copied")
