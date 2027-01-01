"""Round 14, copied libraries: findings reach the CI gate, what was not checked is said, no secret is repeated. No network."""
import contextlib
import importlib.machinery
import importlib.util
import io
import os
import sys
import tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    l = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(l.name, l))
    l.exec_module(m)
    return m


s = load("vorwatch-libscan")
c = s._copied
g = load("vorwatch-gcommon")
ci = load("vorwatch-ci")
ap = load("vorwatch-attackpath")

# 1. every ecosystem libscan names is read by the CI and the attack path: C/C++, Pub, CocoaPods ... were dropped
assert set(s.ECOSYSTEMS) <= set(g.ECOSYSTEMS), set(s.ECOSYSTEMS) - set(g.ECOSYSTEMS)
assert set(s.ECOSYSTEMS) <= set(ap.ECOSYSTEMS), set(s.ECOSYSTEMS) - set(ap.ECOSYSTEMS)
line = "FIND\tC/C++\tlibwebp\t1.3.1\tCVE-2023-4863\tHIGH\t1.3.2\t/r/third_party/libwebp/src/dec/vp8i_dec.h\t"
finds, problems, _ = g.parse_lines(line)
assert len(finds) == 1 and finds[0]["sev"] == "HIGH" and finds[0]["package"] == "libwebp" and finds[0]["eco"] == "C/C++", finds
assert "patched in by hand" in finds[0]["why"], finds[0]["why"]       # version only: a backport is not seen
for eco in ("Pub", "CocoaPods", "Hackage", "CPAN"):
    assert g.parse_lines(line.replace("C/C++", eco))[0], eco
assert ap.parse(line) == ("entry", "HIGH", "/r/third_party/libwebp/src/dec/vp8i_dec.h", "high library libwebp 1.3.1 (CVE-2023-4863)")

# 2. what libscan says it left out is not a clean pass in CI
out, problem = ci.lib_gaps("OK\tself-test\nGAP\tC/C++: 1 copied library listed but not checked (the offline database has no records by repository)\n"
                           "GAP\t1 folder(s) more than 7 levels down were not searched (raise VORWATCH_LIB_DEPTH), first: /x\n"
                           "GAP\tcopied libraries: only the first 2000 of 3013 files were read\n"
                           "GAP\tC/C++: 2 of 2 copied libraries were compared with the CVE records\nOK\tcomplete", None)
assert out.count("ERR\tlibs\t") == 3 and "GAP\tC/C++: 2 of 2" in out, out
_, notes, _ = g.parse_lines(out)
assert any("not checked (the offline database" in n for n in notes) and any("levels down" in n for n in notes), notes
assert "ERR" not in ci.lib_gaps("GAP\tJulia: 3 package(s) listed but not checked (OSV publishes no advisories for them)", None)[0]     # it would never pass
src = open(os.path.join(BIN, "vorwatch-ci"), encoding="utf-8").read()
assert src.count('"VORWATCH_LIB_DEPTH": CI_DEPTH') == 2, "libscan in CI must look as deep as the other scanners"

# 3. a version that is not one is never repeated whole: a key-shaped value stays out of GAP lines and status
key = "AKIA" + "Q" * 16
tok = "ghp" + "_" + "a" * 30
for text in ('#define ZLIB_VERSION "%s"\n' % key, '#define ZLIB_VERSION "1.2.3-%s"\n' % tok):
    said = c.read_copy("zlib.h", text)
    assert isinstance(said, str) and key not in said and tok not in said and "[...]" in said, said
assert "1.2.11.zlib-ng" in c.read_copy("zlib.h", '#define ZLIB_VERSION "1.2.11.zlib-ng"\n')

# 4. a plugin's own comment naming jQuery is not jQuery; the banner opens a comment or a line
assert c.read_copy("jquery.js", "/* this plugin needs jQuery v1.12.4 or later */") is None
assert c.read_copy("jquery.js", "/*! jQuery Migrate v3.0.0 | jQuery v1.8.3 */") is None
for name, text, want in (("jquery.js", "/*! jQuery v1.8.3 jquery.com */", "1.8.3"),
                         ("angular.min.js", "/*\n AngularJS v1.5.8\n (c) 2010", "1.5.8"),
                         ("purify.min.js", "/*! @license DOMPurify 2.0.7 | (c)", "2.0.7"),
                         ("underscore.js", "//     Underscore.js 1.8.3\n", "1.8.3"),
                         ("video.min.js", "/**\n * @license\n * Video.js 7.10.2 <http", "7.10.2")):
    got = c.read_copy(name, text)
    assert got and got[2] == want, (name, got)

# 5. a minified copy whose banner was stripped: the version in its file name
assert c.read_copy("jquery-1.8.3.min.js", "!function(e,t){}")[:3] == ("npm", "jquery", "1.8.3")
assert not c.wanted("/app/static", "jquery-3.5.1-rc1.min.js")
assert c.read_copy("jquery.min.js", "!function(e,t){}") is None

# 6. a link named like a copied library that points out of the project is not read
top = tempfile.mkdtemp(prefix="vwr14-")
outside = tempfile.mkdtemp(prefix="vwr14-out-")
with open(os.path.join(outside, "zlib.h"), "w") as f:
    f.write('#define ZLIB_VERSION "1.2.11"\n')
os.symlink(os.path.join(outside, "zlib.h"), os.path.join(top, "zlib.h"))
with open(os.path.join(top, "inside.h"), "w") as f:
    f.write('#define ZLIB_VERSION "1.2.11"\n')
os.makedirs(os.path.join(top, "lib"))
os.symlink(os.path.join(top, "inside.h"), os.path.join(top, "lib", "zlib.h"))
s.ROOTS = [top]
said = io.StringIO()
with contextlib.redirect_stdout(said):
    got = s.read_copies([os.path.join(top, "zlib.h"), os.path.join(top, "lib", "zlib.h")])
assert got == {("C/C++", "zlib", "1.2.11"): os.path.join(top, "lib", "zlib.h")}, got
assert "link out of the folder" in said.getvalue(), said.getvalue()
print("ok  r14 copied")
