"""Pods matched to Swift advisories by source repository. No network."""
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import sys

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


assert m.pod_repo(spec(git="https://github.com/Sparkle-Project/sparkle.git", tag="v2.0.0"), "2.0.0") == "github.com/sparkle-project/Sparkle"
assert m.pod_repo(spec(git="https://github.com/a/b.git", tag="9"), "2.0.0") is None
assert m.pod_repo(spec(http="https://example.com/x.zip"), "1") is None
assert m.podspec_url("../x", "1") is None


class Cloud:
    on, sent = True, []

    def allowed(self, name):
        return self.on, "" if self.on else "cocoapods-specs is off"

    def call(self, name, url, what, **kw):
        self.sent.append(url)
        if "/Quiet/" in url:
            return spec(git="https://github.com/o/quiet.git", tag="3.0")
        return spec(http="https://github.com/sparkle-project/Sparkle/releases/download/2.0.0/S.tar.xz")


def post(path, body, timeout=0):
    return {"results": [{"vulns": [{"id": "GHSA-x"}]} if q["package"]["name"].endswith("Sparkle") else {} for q in body["queries"]]}


def scan(**kw):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        hits = s.pod_scan(pods, kw.get("local", False), kw.get("down", False))
    return hits, out.getvalue()


s._cloud, s.post = Cloud, post
hits, out = scan()
assert hits == [("CocoaPods", "Sparkle", "2.0.0", "Podfile.lock", ["GHSA-x"])], hits
assert "2 of 3" in out and "no pod is cleared" in out, out
assert not any("Mine" in u for u in Cloud.sent), Cloud.sent
for kw in ({"local": True}, {"down": True}):
    assert scan(**kw)[0] == [] and "not checked" in scan(**kw)[1]
Cloud.on = False
del Cloud.sent[:]
hits, out = scan()
assert not hits and not Cloud.sent and "3 package(s) listed but not checked" in out, out
print("ok  cocoapods")
