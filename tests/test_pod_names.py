"""Pods matched by name, and ranges in a Podfile or cpanfile with no lock file. No network."""
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import sys
import tempfile

sys.dont_write_bytecode = True
_l = importlib.machinery.SourceFileLoader("s", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-libscan"))
s = importlib.util.module_from_spec(importlib.util.spec_from_loader("s", _l))
_l.exec_module(s)
m = s._more

assert m.pod_upstream("boost", "1.84.0") == ("https://github.com/boostorg/boost", "boost-1.84.0", "1.84.0")
assert m.pod_upstream("OpenSSL-Universal", "3.3.3001")[1:] == ("openssl-3.3.3", "3.3.3")
assert m.pod_upstream("OpenSSL-Universal", "1.1.1100") is None and m.pod_upstream("Other", "1.0") is None
assert m.pod_upstream("fmt", "1.0-beta") is None

LOCK = """PODS:
  - boost (1.84.0)
  - glog (0.3.5)
  - fmt (1.0.0)

DEPENDENCIES:
  - boost (from `../node_modules/react-native/third-party-podspecs/boost.podspec`)
  - fmt (from `../modules/fmt`)
  - glog (from `build/rndeps-facades/glog`)
"""
m.podfile_lock("Podfile.lock", lambda p: LOCK, None)
assert m.VENDORED == {("boost", "1.84.0"), ("glog", "0.3.5")}, m.VENDORED      # a folder of the project's own is not

LIST = b"A/1.0/2.0\nThing/1.0.0/1.2.0/1.2.5/1.3.0/2.0.0-rc1/2.0.0\n"
assert m.pod_allowed(LIST, "Thing", ("~> 1.2",)) == ["1.2.0", "1.2.5", "1.3.0"]
assert m.pod_allowed(LIST, "Thing", ("~> 1.2.0",)) == ["1.2.0", "1.2.5"]
assert m.pod_allowed(LIST, "Thing", (">= 1.3", "< 3")) == ["1.3.0", "2.0.0"]
assert m.pod_allowed(LIST, "Thing", ()) == ["1.0.0", "1.2.0", "1.2.5", "1.3.0", "2.0.0"]
assert m.pod_allowed(LIST, "Thing", ("~> x",)) is None


def read(name, text):
    with tempfile.TemporaryDirectory() as top:
        os.mkdir(os.path.join(top, ".git"))
        path = os.path.join(top, name)
        with open(path, "w") as f:
            f.write(text)
        with contextlib.redirect_stdout(io.StringIO()):
            s.PARSERS[name](path)


read("Podfile", "pod 'Thing', '~> 1.2'\npod 'Own', '~> 1', :git => 'https://example.com/o.git'\npod 'Odd', VERSION\n")
assert [k for k in m.RANGED] == [("Thing", ("~> 1.2",))], m.RANGED
read("cpanfile", "requires 'Foo::Bar', '>= 1.0, < 2.0';\nrequires 'Any';\nrequires 'Var', $v;\n")
assert sorted(s.CPAN_RANGED) == [("Any", ""), ("Foo-Bar", ">= 1.0, < 2.0")], s.CPAN_RANGED


def adv(vid, affected):
    return {"id": vid, "affected_versions": [affected]}


DB = json.dumps({"dists": {
    "Foo-Bar": {"versions": [{"version": v} for v in ("0.9", "1.0", "1.5", "1.9_01", "2.0")],
                "advisories": [adv("ALL", "<1.9"), adv("SOME", "<1.2")]},
    "Any": {"versions": [{"version": "1.0"}, {"version": "2.0"}], "advisories": [adv("OLD", "<2.0")]}}}).encode()
hits, _, checked = m.cpan_range_hits(DB, s.CPAN_RANGED)
assert hits == [("CPAN", "Foo-Bar", ">= 1.0, < 2.0", list(s.CPAN_RANGED.values())[0], ["ALL"])] and checked == 2, hits


class Cloud:
    def allowed(self, name):
        return name != "nvd-pods", "off" if name == "nvd-pods" else ""

    def call(self, name, url, what, **kw):
        if "all_pods_versions" in url:
            return LIST
        return json.dumps({"source": {"git": "https://github.com/o/thing.git", "tag": "v1.3.0"}}).encode()


def post(path, body, timeout=0):
    out = []
    for q in body.get("queries", []):
        ids = {"v1.2.0": ["CVE-BOTH", "CVE-OLD"], "v1.2.5": ["CVE-BOTH"], "v1.3.0": ["CVE-BOTH"], "boost-1.84.0": ["CVE-B"]}
        out.append({"vulns": [{"id": i} for i in ids.get(q["version"], [])]})
    return {"results": out} if path == "/querybatch" else {}


s._cloud, s.post = Cloud, post
s.by_number = lambda repo, tag, found: (set(), set())
s.no_records = lambda repos: None
out = io.StringIO()
with contextlib.redirect_stdout(out):
    hits = s.pod_scan([("boost", "1.84.0", "Podfile.lock"), ("glog", "9.9", "Podfile.lock")], False, False)
assert hits[0][:3] == ("CocoaPods", "Thing", "~> 1.2") and hits[0][4] == ["CVE-BOTH"], (hits, out.getvalue())
assert hits[1][:3] == ("CocoaPods", "boost", "1.84.0") and hits[1][4] == ["CVE-B"] and len(hits) == 2, hits
assert "stay not checked" in out.getvalue(), out.getvalue()
print("ok  pod names and ranges")
