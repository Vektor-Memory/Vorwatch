"""Pods matched to Swift advisories and CVE records by source repository and tag. No network."""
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

LOCK = """PODS:
  - Sparkle (2.0.0)
  - Mine (1.0)
  - Quiet/Core (3.0)

SPEC REPOS:
  trunk:
    - Quiet
    - Sparkle
  https://git.example.com/specs.git:
    - Mine
"""
pk = m.podfile_lock("Podfile.lock", lambda p: LOCK, None)
pods = [(n, v, "Podfile.lock") for _, n, v in pk]
assert m.TRUNK == {("Sparkle", "2.0.0"), ("Quiet", "3.0")}, m.TRUNK


def spec(**source):
    return json.dumps({"source": source}).encode()


assert m.pod_source(spec(git="https://github.com/Sparkle-Project/sparkle.git", tag="v2.0.0"), "2.0.0") == (
    "https://github.com/Sparkle-Project/sparkle", "v2.0.0", "github.com/sparkle-project/Sparkle")
# a tag that is not the version: CVE records go by tag, Swift advisories are not asked
assert m.pod_source(spec(git="https://github.com/a/b.git", tag="9"), "2.0.0") == ("https://github.com/a/b", "9", None)
assert m.pod_source(spec(git="https://chromium.googlesource.com/webm/libwebp", tag="v1.2.4"), "1.2.4") == (
    "https://chromium.googlesource.com/webm/libwebp", "v1.2.4", None)
assert m.pod_source(spec(http="https://github.com/a/b/releases/download/2.0/S.zip"), "2.0") == ("https://github.com/a/b", "2.0", "github.com/a/b")
for bad in ({"http": "https://example.com/x.zip"}, {"git": "https://github.com/a/b.git", "commit": "0" * 40}, {"git": "file:///a/b", "tag": "1"},
            {"git": "https://user:pw@github.com/a/b.git", "tag": "1"}, {"git": "https://github.com/a/b.git", "tag": "1 2"}):
    assert m.pod_source(spec(**bad), "1") is None, bad
assert m.pod_queries("https://github.com/A/b", "v1", "1", "github.com/A/b") == [
    ("GIT", "https://github.com/A/b", "v1"), ("GIT", "https://github.com/a/b", "v1"), ("SwiftURL", "github.com/A/b", "1"), ("SwiftURL", "github.com/a/b", "1")]
assert m.podspec_url("../x", "1") is None


class Cloud:
    on, sent = True, []

    def allowed(self, name):
        return self.on, "" if self.on else "cocoapods-specs is off"

    def call(self, name, url, what, **kw):
        self.sent.append(url)
        if name == "nvd-pods":
            return NVD.get(url.rsplit(":", 1)[1], {"totalResults": 0, "vulnerabilities": []})
        if "/Quiet/" in url:
            return spec(git="https://github.com/o/quiet.git", tag="3.0")
        return spec(http="https://github.com/sparkle-project/Sparkle/releases/download/2.0.0/S.tar.xz")


def answer(q):
    eco, name = q["package"]["ecosystem"], q["package"]["name"]
    if q.get("page_token"):
        return {"vulns": [{"id": "CVE-2"}]}
    if eco == "GIT" and name == "https://github.com/sparkle-project/sparkle":      # small letters, two pages
        return {"vulns": [{"id": "CVE-1"}], "next_page_token": "t"}
    return {"vulns": [{"id": "GHSA-x"}]} if eco == "SwiftURL" and name.endswith("Sparkle") else {}


def post(path, body, timeout=0):
    if path == "/query":         # every record of one repository, whatever the version
        return {}
    return {"results": [answer(q) for q in body["queries"]]}


def scan(**kw):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        hits = s.pod_scan(pods, kw.get("local", False), kw.get("down", False))
    return hits, out.getvalue()


def cve(vid, vendor="sparkle_project", product="sparkle", version="*", sw="*", status="Analyzed", **bounds):
    cpe = "cpe:2.3:a:%s:%s:%s:*:*:*:*:%s:*:*" % (vendor, product, version, sw)
    return {"cve": {"id": vid, "vulnStatus": status, "metrics": {"cvssMetricV2": [{"baseSeverity": "MEDIUM"}]},
                    "configurations": [{"nodes": [{"cpeMatch": [dict(bounds, vulnerable=True, criteria=cpe)]}]}]}}


ENTRIES = [cve("CVE-2000-0001", versionEndIncluding="2.0"), cve("CVE-2000-0002", versionEndExcluding="2.0"),
           cve("CVE-2000-0003", version="2.0.0"), cve("CVE-2000-0004"), cve("CVE-2000-0005", vendor="other", versionEndIncluding="9.0"),
           cve("CVE-2000-0006", sw="node.js", versionEndIncluding="9.0"), cve("CVE-2000-0007", status="Rejected", version="2.0.0"),
           cve("CVE-2000-0008", versionStartExcluding="2.0.0", versionEndIncluding="3.0")]
NVD = {"sparkle": {"totalResults": len(ENTRIES), "vulnerabilities": ENTRIES}}
assert m.nvd_product("https://github.com/o/Sparkle")[0] == "sparkle"
got, unsure = m.nvd_records(NVD["sparkle"], "https://github.com/sparkle-project/Sparkle", "2.0.0", s._copied.number)
assert sorted(got) == ["CVE-2000-0001", "CVE-2000-0003"] and unsure == {"CVE-2000-0004"}, (got, unsure)
assert s.sev_of(got["CVE-2000-0001"]) == "MEDIUM"
s.CACHE, s.NVD_PAUSE = os.path.join(tempfile.mkdtemp(), "cache.json"), 0
s._cloud, s.post = Cloud, post
hits, out = scan()
assert hits == [("CocoaPods", "Sparkle", "2.0.0", "Podfile.lock", ["CVE-1", "CVE-2", "CVE-2000-0001", "CVE-2000-0003", "GHSA-x"])], hits
assert "2 of 2 public pod(s)" in out and "no pod is cleared" in out and "1 pod(s) from local" in out, out
assert not any("Mine" in u for u in Cloud.sent), Cloud.sent
assert "2 were also compared with NVD" in out and "1 CVE(s) of those products" in out, out
assert s.REPO_RECORDS["CVE-2000-0001"]["database_specific"] == {"severity": "MEDIUM"}
del Cloud.sent[:]
assert scan()[0] == hits and not any("nvd.nist" in u for u in Cloud.sent), Cloud.sent      # kept answers are used
os.remove(os.path.join(os.path.dirname(s.CACHE), "vorwatch-nvd-pods.json"))
s.MAX_NVD = 0
later, out = scan()
assert "2 not yet asked of NVD" in out and later[0][4] == ["CVE-1", "CVE-2", "GHSA-x"], out
s.MAX_NVD = 20
Cloud.allowed = lambda self, name: (name != "nvd-pods", "nvd-pods is off" if name == "nvd-pods" else "")
del Cloud.sent[:]
later, out = scan()
assert "NVD was not asked (nvd-pods is off)" in out and not any("nvd.nist" in u for u in Cloud.sent), out
Cloud.allowed = lambda self, name: (self.on, "" if self.on else "cocoapods-specs is off")
for kw in ({"local": True}, {"down": True}):
    assert scan(**kw)[0] == [] and "not checked" in scan(**kw)[1]
s.post = lambda path, body, timeout=0: {"results": []}      # a short answer is an error, and nothing counts as compared
hits, out = scan()
assert hits[0][4] == ["CVE-2000-0001", "CVE-2000-0003"] and "ERR\t" in out and "0 of 2" in out and "not compared: Quiet, Sparkle" in out, out
s.post = post

# the fixed version of a CVE record stands beside its commits; commits and other repositories are left out
record = {"affected": [{"ranges": [{"type": "GIT", "repo": repo, "events": [{"fixed": "c" * 40}], "database_specific": {"extracted_events": [
    {"range": [{"introduced": "0"}, {"fixed": fix}, {"fixed": "c" * 40}]}]}}]} for repo, fix in (("https://github.com/a/b", "1.3.0"), ("https://github.com/x/y", "9.9"))]}
assert s.fixed_of(record, "CocoaPods", "https://github.com/A/b") == "1.3.0"
swift = {"affected": [{"package": {"name": "github.com/a/b"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.1"}]}]}]}
assert s.fixed_of(swift, "CocoaPods", "https://github.com/a/B") == "2.1" and s.fixed_of(swift, "SwiftURL", "github.com/a/b") == "2.1"

Cloud.on = False
del Cloud.sent[:]
hits, out = scan()
assert not hits and not Cloud.sent and "3 package(s) listed but not checked" in out, out
# a fuzzing record names one project; other pods built from the same repository are not reported for it
fuzz = {"affected": [{"package": {"ecosystem": "OSS-Fuzz", "name": "firestore"}}]}
sdk = "https://github.com/firebase/firebase-ios-sdk"
assert s._more.other_part(fuzz, sdk, "FirebaseAuth") and s._more.other_part(fuzz, sdk + ".git", "Firebase/Core")
assert not s._more.other_part(fuzz, sdk, "FirebaseFirestore") and not s._more.other_part(fuzz, sdk, "Firebase/Firestore")
own = {"affected": [{"package": {"ecosystem": "OSS-Fuzz", "name": "libwebp"}}]}
assert not s._more.other_part(own, "https://github.com/webmproject/libwebp", "WebP")
assert not s._more.other_part({"affected": [{"ranges": []}]}, sdk, "FirebaseAuth") and not s._more.other_part(None, sdk, "FirebaseAuth")
print("ok  cocoapods")
