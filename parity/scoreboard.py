#!/usr/bin/env python3
"""python3 parity/scoreboard.py [--only ID,ID | --write-doc]  - one grade for every parity row, from checks run now.

green    shipped, tested, and the command ran here today
basic    works, but narrower than the row's full meaning
partial  something in the row has not been run for real, or a check failed
missing  not built

A row never ranks above the grade written for it below. A check that fails or cannot run lowers it to partial.
Meant for a throwaway CI runner: it starts containers and uses sudo. Test keys are made at run time, never stored.
Exit: 1 when a test file or a live check fails, else 0.
"""
import base64
import bz2
import hashlib
import importlib.machinery
import importlib.util
import io
import threading
from http import server as httpd
from http.client import HTTPException
import contextlib
import json
import os
import random
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")
CLI = os.path.join(BIN, "vorwatch")
TRACEE = "aquasec/tracee@sha256:cfbbfee972e64a644f6b1bac74ee26998e6e12442697be4c797ae563553a2a5b"


class Failed(Exception):
    pass


def need(cond, why):
    if not cond:
        raise Failed(why)


def no_crash(name, rc_out):
    """a Python helper that crashes ends with 1, the same code as "found": a crash must never grade as a find"""
    if "Traceback (most recent call last)" in rc_out[1]:
        print(rc_out[1][-3000:])
        raise Failed("%s crashed" % name)
    return rc_out


def sh(args, env=None, timeout=600, cwd=None, stdin=None, ok=None):
    """(exit code, output). ok: exit codes that are not a failure."""
    try:
        r = subprocess.run(args, env=env, timeout=timeout, cwd=cwd, input=stdin, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True, errors="replace",
                           stdin=subprocess.DEVNULL if stdin is None else None)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Failed("%s could not run (%s)" % (os.path.basename(args[0]), type(e).__name__))
    if ok is not None and r.returncode not in ok:
        print("--- %s\n%s" % (" ".join(map(str, args[:6])), r.stdout[-3000:]))
        raise Failed("%s ended with %d" % (" ".join(os.path.basename(str(a)) for a in args[:3]), r.returncode))
    return r.returncode, r.stdout


class Narrow(Exception):
    """it ran, but with a fault that keeps the row at basic"""


class Box:
    """a private folder with its own data, settings and switches"""

    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="vw-score-")
        os.chmod(self.dir, 0o755)
        self.env = dict(os.environ, VORWATCH_DIR=self.path("data"), VORWATCH_CONFIG=self.path("none.conf"),
                        VORWATCH_CLOUD_CONF=self.path("cloud.conf"))
        os.makedirs(self.env["VORWATCH_DIR"], exist_ok=True)

    def path(self, *names):
        return os.path.join(self.dir, *names)

    def put(self, name, data):
        full = self.path(name)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())
        return full

    def vw(self, *args, ok=(0,), env=None, **kw):
        return no_crash("vorwatch " + " ".join(map(str, args[:1])),
                        sh(["bash", CLI, *args], env=dict(self.env, **(env or {})), ok=ok, **kw))

    def on(self, service):
        self.vw("cloud", "on", service)


def pick(alphabet, n):
    return "".join(secrets.choice(alphabet) for _ in range(n))


def fake_key():
    return "AKIA" + pick("BCDFGHJKLMNPQRSTVWXZ23456789", 16)


# ---------------------------------------------------------------- live checks: return a short note

def library_scan(b):
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.5",
           "components": [{"type": "library", "name": "django", "version": "2.0.0", "purl": "pkg:pypi/django@2.0.0"}]}
    out = b.vw("libs", "--sbom", b.put("bom.json", json.dumps(bom)), ok=(0, 1))[1]
    found = sum(int(n) for n in re.findall(r"(?m)^total \S+: (\d+)", out))
    need(found, "no advisory came back for an old django")
    return "%d advisories for an old django, live" % found


# the scan's own words when the download failed at the other end; a wrong address or an unreadable list is still a failure
CPAN_DOWN = re.compile(r"CPAN package\(s\) NOT checked: the advisory database could not be used "
                       r"\((HTTPError: HTTP Error (?:429|5\d\d)|URLError|TimeoutError|RemoteDisconnected|ConnectionResetError|IncompleteRead)\b")


def more_locks(b):
    """one old and one fixed or harmless package for each of the three files, against the real sources"""
    b.put("app/renv.lock", json.dumps({"Packages": {n: {"Package": n, "Version": v, "Source": "Repository", "Repository": "CRAN"}
                                                    for n, v in (("commonmark", "1.7"), ("R6", "2.5.1"))}}))
    b.put("app/cpanfile.snapshot", "# carton snapshot format: version 1.0\nDISTRIBUTIONS\n  YAML-LibYAML-0.38\n    pathname: x\n  Try-Tiny-0.31\n    pathname: x\n")
    b.put("app/Podfile.lock", "PODS:\n  - libavif (0.11.1)\n  - libwebp (1.3.1)\n  - SwiftNIOHTTP1 (2.40.0)\n  - SnapKit (5.6.0)\n\n"
          "SPEC REPOS:\n  trunk:\n    - libavif\n    - libwebp\n    - SwiftNIOHTTP1\n    - SnapKit\n")
    # libwebp copied in by hand: one from before the fix of CVE-2023-4863, one with it
    for folder, minor, rev in (("old", 2, 4), ("fixed", 3, 2)):
        b.put("app/%s/src/dec/vp8i_dec.h" % folder, "#define DEC_MAJ_VERSION 1\n#define DEC_MIN_VERSION %d\n#define DEC_REV_VERSION %d\n" % (minor, rev))
    for service in ("cocoapods-specs", "cpan-advisories"):
        b.on(service)
    for wait in (10, 30, 0):
        out = no_crash("libscan", sh([sys.executable, os.path.join(BIN, "vorwatch-libscan")], ok=(0,),
                                     env=dict(b.env, VORWATCH_LIB_ROOTS=b.path("app"), VORWATCH_LIB_MAX_DETAIL="100")))[1]
        down = CPAN_DOWN.search(out)
        if not down:
            break
        time.sleep(wait)
    print("\n".join(line for line in out.splitlines() if line.startswith(("ERR", "GAP"))))
    if down:
        raise Narrow("the CPAN advisory list could not be downloaded in this run (%s); the scan says so" % down.group(1))
    found = {tuple(line.split("\t")[1:3]) for line in out.splitlines() if line.startswith("FIND\t")}
    for want in (("CRAN", "commonmark"), ("CPAN", "YAML-LibYAML"), ("CocoaPods", "libavif"), ("CocoaPods", "SwiftNIOHTTP1")):
        need(want in found, "no advisory came back for an old %s (%s)" % want[::-1])
    for quiet in (("CRAN", "R6"), ("CPAN", "Try-Tiny"), ("CocoaPods", "SnapKit")):
        need(quiet not in found, "%s (%s) was reported" % quiet[::-1])
    webp = {tuple(line.split("\t")[i] for i in (1, 3)) for line in out.splitlines() if line.startswith("FIND\t") and "\tlibwebp\t" in line and "\tCVE-2023-4863\t" in line}
    need(webp == {("CocoaPods", "1.3.1"), ("C/C++", "1.2.4")}, "CVE-2023-4863 was not reported for exactly the two old copies of libwebp: %s" % sorted(webp))
    need("4 of 4 public pod(s) were compared" in out, "not every pod was compared")
    return "old R, Perl and CocoaPods packages found against the real sources, harmless ones quiet"


def licence_online(b):
    lock = {"name": "d", "lockfileVersion": 3, "packages": {"": {"name": "d"}, "node_modules/lodash": {"version": "4.17.21"}}}
    b.put("app/package-lock.json", json.dumps(lock))
    # a small clean container, so the runner's own few thousand packages are not looked up as well
    said = sh(["docker", "run", "--rm", "-v", ROOT + ":/vw:ro", "-v", b.dir + ":/w", "-e", "VORWATCH_LIB_ROOTS=/w/app",
               "-e", "VORWATCH_CLOUD_CONF=/tmp/cloud.conf", "-e", "VORWATCH_DIR=/tmp/data", "python:3.13-slim", "bash", "-c",
               "bash /vw/bin/vorwatch cloud on licences && bash /vw/bin/vorwatch sbom --online --out /tmp/bom.json; cp /tmp/bom.json /w/bom.json && chmod a+r /w/bom.json"])[1]
    parts = []
    if os.path.exists(b.path("bom.json")):
        with open(b.path("bom.json")) as f:
            parts = [c for c in json.load(f).get("components", []) if c.get("name") == "lodash"]
    if not (parts and "MIT" in json.dumps(parts[0].get("licenses", []))):
        print(said[-3000:])
        raise Failed("the real licence service gave no licence")
    return "real licence service answered"


def packed_secrets(b):
    key = fake_key()
    line = "aws_access_key_id = %s\n" % key
    z, t = io.BytesIO(), io.BytesIO()
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as f:
        f.writestr("settings.ini", line)
    with tarfile.open(fileobj=t, mode="w:gz") as f:
        info = tarfile.TarInfo("settings.ini")
        info.size = len(line)
        f.addfile(info, io.BytesIO(line.encode()))
    cases = {"zip": ("a.zip", z.getvalue(), "src/a.zip!settings.ini"), "tar": ("a.tar.gz", t.getvalue(), "src/a.tar.gz!settings.ini"),
             "base64": ("conf.txt", "blob=%s\n" % base64.b64encode(line.encode()).decode(), "src/conf.txt")}
    for label, (name, data, where) in cases.items():
        b.put("%s/src/%s" % (label, name), data)
        rc, out = b.vw("ci", b.path(label), "--fail-on", "HIGH", "--out", b.path("out-" + label), ok=(0, 1, 2, 3))
        need(rc == 1, "a key inside %s did not fail a HIGH gate" % label)
        need(key not in out, "a key value was printed")
        found = report(b.path("out-" + label, "vorwatch-triage.json"), "findings")
        need(("HIGH", where) in [(e.get("sev"), e.get("path")) for e in found if e.get("category") == "secret"],
             "the HIGH gate for %s did not fail on the planted key" % label)
        gl = report(b.path("out-" + label, "gl-secret-detection-report.json"), "vulnerabilities")
        need([v.get("location", {}).get("file") for v in gl] == [where], "the GitLab report for %s does not hold the key" % label)
    return "zip, tar and base64 each failed a HIGH gate"


def report(path, key):
    """a list from a JSON report; a missing or damaged report is a failed check"""
    try:
        with open(path, encoding="utf-8") as f:
            got = json.load(f)[key]
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise Failed("%s could not be read (%s)" % (os.path.basename(path), type(e).__name__))
    need(isinstance(got, list), "%s has no %s list" % (os.path.basename(path), key))
    return got


def find_lines(out):
    return [line.split("\t") for line in out.splitlines() if line.startswith("FIND\t")]


def starter_rules(b):
    rules = os.path.join(ROOT, "rules", "starter.json")
    b.vw("rules", "test", rules)
    b.put("app/a.py", "import requests\nrequests.get('https://example.com', verify=False)\n")
    b.put("clean/a.py", "import requests\nrequests.get('https://example.com', timeout=5)\n")
    out = b.vw("rules", "run", rules, b.path("app"), ok=(0, 1))[1]
    hits = [f for f in find_lines(out) if f[3:4] == [b.path("app", "a.py") + ":2"] and "[rule py-requests-unverified]" in f[4]]
    need(hits, "the starter rules did not find the planted line")
    need(not find_lines(b.vw("rules", "run", rules, b.path("clean"), ok=(0,))[1]), "the starter rules flagged a clean file")
    return "starter rules test themselves and find a planted line"


def more_languages(b):
    # request input crosses two functions in two files; the clean copy differs only by the check or the bound value
    flows = {
        "kotlin": ({"A.kt": "@GetMapping(\"/u\")\nfun u(@RequestParam n: String): String {\n    val q = n.trim().let { it.lowercase() }\n    return userRows(q)\n}\n",
                    "B.kt": "fun userRows(n: String): String {\n    return st.executeQuery(\"select '$n'\").toString()\n}\n"},
                   "B.kt:2", "B.kt", "\"select '$n'\"", "\"select ?\", n"),
        "rust": ({"a.rs": "async fn h(Query(p): Query<Find>) -> String {\n    let Some(n) = p.name else { return String::new() };\n    user_rows(&n)\n}\n",
                  "b.rs": "pub fn user_rows(n: &str) -> String {\n    sqlx::query(&format!(\"select '{n}'\")).to_string()\n}\n"},
                 "b.rs:2", "b.rs", "&format!(\"select '{n}'\")).to_string()", "\"select $1\").bind(n).to_string()"),
        "swift": ({"a.swift": "func h(req: Request) throws -> Response {\n    guard let n = req.query[String.self, at: \"n\"] else { throw Abort(.badRequest) }\n    return userRows(n)\n}\n",
                   "b.swift": "func userRows(_ n: String) -> Response {\n    return db.raw(\"select '\\(raw: n)'\")\n}\n"},
                  "b.swift:2", "b.swift", "'\\(raw: n)'", "\\(bind: n)"),
        "scala": ({"A.scala": "class A extends Controller {\n  def h(name: String) = Action { request =>\n    Ok(Hosts.pingHost(name))\n  }\n}\n",
                   "B.scala": "object Hosts {\n  def pingHost(n: String) =\n    s\"ping $n\".!!\n}\n"},
                  "B.scala:3", "B.scala", "s\"ping $n\".!!", "Seq(\"ping\", n).!!"),
    }
    for lang, (files, where, changed, old, new) in flows.items():
        for kind in ("bad", "good"):
            top = "%s-%s" % (lang, kind)
            for name, text in files.items():
                b.put("%s/%s" % (top, name), text.replace(old, new) if kind == "good" and name == changed else text)
            out = no_crash("vorwatch-coderules-more", sh([sys.executable, os.path.join(BIN, "vorwatch-coderules-more")],
                                                         env=dict(b.env, VORWATCH_PAR_ROOTS=b.path(top)), ok=(0, 1, 2)))[1]
            hits = [f for f in find_lines(out) if len(f) > 3 and any(c.endswith(where) for c in f)]
            need(out.startswith("OK") and (len(hits) == 1 if kind == "bad" else not find_lines(out)), "the %s %s sample was judged wrongly" % (kind, lang))
    return "Kotlin, Rust, Swift and Scala flows found across two files, their checked copies quiet"


def history_secrets(b):
    key = fake_key()
    repo = b.path("repo")
    b.put("repo/c.txt", base64.b64encode(("aws_access_key_id = %s\n" % key).encode()).decode() + "\n")
    git = ["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    sh(git + ["init", "-q"], ok=(0,))
    sh(git + ["add", "."], ok=(0,))
    sh(git + ["commit", "-qm", "a"], ok=(0,))
    sh(git + ["rm", "-q", "c.txt"], ok=(0,))
    sh(git + ["commit", "-qm", "b"], ok=(0,))
    rc, out = b.vw("deep-secrets", "history", repo, ok=(0, 1, 3))
    need(rc == 1 and re.search(r"(?m)^SECRET\t.*\tc\.txt:1\t.*base64", out), "a deleted base64 key was not found in history")
    need(key not in out, "a key value was printed")
    return "deleted base64 key found in real history"


def image_secrets(b):
    key = fake_key()
    b.put("img/key.txt", "aws_access_key_id = %s\n" % key)
    b.put("img/Dockerfile", "FROM alpine:3.20\nCOPY key.txt /app/key.txt\nRUN rm /app/key.txt\n")
    sh(["docker", "build", "-q", "-t", "vw-score-secret", b.path("img")], ok=(0,))
    tar = b.path("img.tar")
    sh(["docker", "save", "vw-score-secret", "-o", tar], ok=(0,))
    rc, out = b.vw("deep-secrets", "image", tar, ok=(0, 1, 3))
    need(rc == 1 and re.search(r"(?m)^SECRET\t.*key\.txt:1\t", out), "a key removed in a later layer was not found")
    need(key not in out, "a key value was printed")
    return "real docker save tar, key removed in a later layer, found"


def go_binary(b):
    exe = "/usr/libexec/docker/cli-plugins/docker-buildx"
    out = b.vw("gobin", "--list", exe)[1]
    mods = [l.split("\t") for l in out.splitlines() if l.startswith("MOD\t")]
    good = [m for m in mods if len(m) == 5 and m[1] == "Go" and ("/" in m[2] or m[2] == "stdlib") and re.match(r"^v?\d+\.\d+\.\d+", m[3]) and m[4] == exe]
    need(len(good) > 10 and len(good) == len(mods), "the modules of a real Go program were not read with their versions")
    return "%d modules with versions from a real Go program" % len(good)


def reach_calls(b):
    """invented records in the public OSV shape, run through the real command"""
    def rec(eco, extra):
        return {"affected": [{"package": {"name": "zorblib", "ecosystem": eco}, "ecosystem_specific": extra}]}
    records = {"R1": rec("crates.io", {"affects": {"functions": ["zorblib::boom"]}}), "R2": rec("crates.io", {}),
               "G1": rec("Go", {"imports": [{"path": "zorblib", "symbols": ["Boom"]}]})}
    b.put("cache.json", json.dumps(records))
    b.put("rs/Cargo.lock", '[[package]]\nname = "zorblib"\nversion = "1.0.0"\n')
    b.put("rs/a.rs", "fn main() { zorblib::boom(); }\n")
    b.put("go/go.mod", "module d\nrequire zorblib v1.0.0\n")
    b.put("go/a.go", 'package d\nimport "zorblib"\nfunc f() { zorblib.Boom() }\n')
    finds = "".join("FIND\t%s\tzorblib\t1.0.0\t%s\tHIGH\t-\t%s\n" % (eco, vid, b.path(*where)) for eco, vid, where in (
        ("crates.io", "R1", ("rs", "Cargo.lock")), ("crates.io", "R2", ("rs", "Cargo.lock")), ("Go", "G1", ("go", "go.mod"))))
    env = dict(b.env, VORWATCH_LIB_CACHE=b.path("cache.json"), VORWATCH_LIB_ROOTS=b.dir, VORWATCH_OSV_DB="")
    out = subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-reach")], input=finds, env=env,
                         capture_output=True, text=True, timeout=120).stdout
    got = {f[4]: f[6] for f in (l.split("\t") for l in out.splitlines()) if f[0] == "REACH" and len(f) > 6}
    need("seen" in got.get("R1", "") and "seen: Boom" in got.get("G1", ""), "a called affected function was not reported")
    need("unknown" in got.get("R2", ""), "a record with no function list was not reported unknown")
    return "Go and Rust calls found on invented records; " + reach_paths(b) + "; " + reach_more(b)


def reach_more(b):
    """a real library for each of Go, Rust, Ruby and Java, unpacked where its package manager keeps it: one use that reaches the
    weak function and one that does not. Go and Rust advisories list the functions, for Ruby and Java the fix commit tells them"""
    def fetch(url):
        for wait in (5, 15, 0):
            try:
                with urllib.request.urlopen(url, timeout=60) as resp:
                    return resp.read(5000000)
            except (OSError, HTTPException) as e:
                why = type(e).__name__
                time.sleep(wait)
        raise Narrow("call paths found; the check on real Go, Rust, Ruby and Java libraries was not run: %s gave no answer (%s)" % (url.split("/")[2], why))

    def tar(data, mode, into, ends):       # read as text, never run
        with tarfile.open(fileobj=io.BytesIO(data), mode=mode) as t:
            for m in t.getmembers():
                if m.isfile() and re.match(r"^[\w./-]+$", m.name) and ".." not in m.name and m.name.endswith(ends):
                    b.put(into + m.name, t.extractfile(m).read().decode("utf-8", "replace"))
    root = "github.com/dgrijalva/jwt-go@v3.2.0+incompatible/"
    with zipfile.ZipFile(io.BytesIO(fetch("https://proxy.golang.org/github.com/dgrijalva/jwt-go/@v/v3.2.0+incompatible.zip"))) as z:
        for n in z.namelist():
            if n.startswith(root) and re.match(r"^[\w./-]+\.go$", n[len(root):]) and ".." not in n and not n.endswith("_test.go"):
                b.put("libs/go/" + n, z.read(n).decode("utf-8", "replace"))
    tar(fetch("https://static.crates.io/crates/slab/slab-0.4.10.crate"), "r:gz", "libs/cargo/registry/src/index/", (".rs", ".toml"))
    with tarfile.open(fileobj=io.BytesIO(fetch("https://rubygems.org/downloads/git-1.10.0.gem"))) as t:
        tar(t.extractfile("data.tar.gz").read(), "r:gz", "libs/gems/gems/git-1.10.0/", (".rb",))
    jar = b.path("libs", "m2", "org", "yaml", "snakeyaml", "1.30", "snakeyaml-1.30.jar")
    os.makedirs(os.path.dirname(jar), exist_ok=True)
    for end in (".jar", ".pom"):
        with open(jar[:-4] + end, "wb") as f:
            f.write(fetch("https://repo1.maven.org/maven2/org/yaml/snakeyaml/1.30/snakeyaml-1.30" + end))
    lock = '[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["slab"]\n\n[[package]]\nname = "slab"\nversion = "0.4.10"\n' \
           'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
    pom = "<project><modelVersion>4.0.0</modelVersion><groupId>app</groupId><artifactId>app</artifactId><version>1</version><dependencies><dependency>" \
          "<groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>1.30</version></dependency></dependencies></project>\n"
    java = "package app;\nimport org.yaml.snakeyaml.Yaml;\npublic class App {\n  public Object run(String s) {\n    return new Yaml().%s(s);\n  }\n}\n"
    apps = {
        "Go": ("GO-2020-0017", "MapClaims.VerifyAudience", {"go.mod": "module app.test/app\n\ngo 1.16\n\nrequire github.com/dgrijalva/jwt-go v3.2.0+incompatible\n"}, "main.go",
               'package main\n\nimport "github.com/dgrijalva/jwt-go"\n\nfunc use(s string) {\n\tc := jwt.MapClaims{}\n\t%s\n}\n', "c.VerifyAudience(s, true)", "_ = c.Valid()"),
        "Rust": ("RUSTSEC-2025-0047", "Slab.get_disjoint_mut", {"Cargo.lock": lock, "Cargo.toml": '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\nslab = "0.4.10"\n'},
                 "src/main.rs", "use slab::Slab;\nfn main() {\n    let mut s = Slab::new();\n    let a = s.insert(1);\n    %s;\n}\n", "s.get_disjoint_mut([a])", "s.get_mut(a)"),
        "Ruby": ("GHSA-69p6-wvmq-27gg", "Git::Lib.fetch", {"Gemfile": 'source "https://rubygems.org"\ngem "git"\n',
                 "Gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  specs:\n    git (1.10.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  git\n"},
                 "app.rb", 'require "git"\n\nclass App\n  def run(x, y)\n    %s\n  end\nend\n', "Git.open(x).fetch(y)", "Git.open(x).current_branch"),
        "Java": ("GHSA-3mc7-4q67-w48m", "composer.Composer", {"pom.xml": pom}, "src/main/java/app/App.java", java, "load", "dump")}
    for name, (_, _, manifest, file, text, weak, safe) in apps.items():
        for kind, use in (("weak", weak), ("safe", safe)):
            for k, v in dict(manifest, **{file: text % use}).items():
                b.put("calls/%s-%s/%s" % (name, kind, k), v)
    got = {}
    for name, (vid, target, *_) in apps.items():
        for kind in ("weak", "safe"):
            out = b.vw("reach", env={"VORWATCH_LIB_ROOTS": b.path("calls", name + "-" + kind), "VORWATCH_PAR_NO_PIP": "1", "VORWATCH_OSV_DB": "",
                                     "GOMODCACHE": b.path("libs", "go"), "CARGO_HOME": b.path("libs", "cargo"), "GEM_HOME": b.path("libs", "gems"),
                                     "VORWATCH_MAVEN_REPOS": b.path("libs", "m2"), "VORWATCH_LIB_CACHE": b.path("data", "osv.json")}, ok=(0,))[1]
            got[kind] = next((f[5:] for f in (l.split("\t") for l in out.splitlines()) if f[0] == "REACH" and len(f) > 6 and f[4] == vid), ["", ""])
        need(got["weak"][0] == "called" and target in got["weak"][1], "%s: no call path into the weak function of a real library was found" % name)
        need(got["safe"][0] != "called" and "no call path found to " in got["safe"][1], "%s: a use that does not reach the weak function was not told apart" % name)
    return "the same in real Go, Rust, Ruby and Java libraries: the weak use has a call path, the other use has none"


def reach_paths(b):
    """two real npm packages with real advisories that list no function: the fix commit says which, the library files say how"""
    b.on("fix-commits")
    lock = {"lockfileVersion": 3, "packages": {}}
    for name, version in (("minimist", "1.2.5"), ("ini", "1.3.5")):
        with urllib.request.urlopen("https://registry.npmjs.org/%s/-/%s-%s.tgz" % (name, name, version), timeout=60) as resp:
            data = resp.read(5000000)
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:       # read as text, never run
            for m in tar.getmembers():
                if m.isfile() and re.match(r"^package/[\w./-]+$", m.name) and ".." not in m.name:
                    b.put("app/node_modules/%s/%s" % (name, m.name[8:]), tar.extractfile(m).read().decode("utf-8", "replace"))
        lock["packages"]["node_modules/" + name] = {"version": version}
    b.put("app/package-lock.json", json.dumps(lock))
    b.put("app/a.js", "const parse = require('minimist')\nconst ini = require('ini')\nfunction run (x) { return ini.stringify(parse(x)) }\n")
    out = b.vw("reach", env={"VORWATCH_LIB_ROOTS": b.path("app"), "VORWATCH_PAR_NO_PIP": "1", "VORWATCH_OSV_DB": "",
                             "VORWATCH_LIB_CACHE": b.path("data", "osv.json")}, ok=(0,))[1]
    rows = {(f[2], f[4]): f[5:] for f in (l.split("\t") for l in out.splitlines()) if f[0] == "REACH" and len(f) > 6}
    got = rows.get(("minimist", "GHSA-xvch-5gv4-984h"), ["", ""])
    need(got[0] == "called" and "a.js:run > " in got[1] and "setKey" in got[1], "no call path into minimist's setKey was found")
    got = rows.get(("ini", "GHSA-qqgx-2p2h-9c37"), ["", ""])
    need(got[0] == "imported" and got[1].startswith("no call path found to ini/ini.js:decode"), "ini.stringify was not told apart from ini.parse")
    return "call path from an app into real minimist found, and none from ini.stringify into ini's decode (functions read from the fix commits)"


def images(b):
    notes = []
    for image in ("debian:11", "ubuntu:20.04", "rockylinux:9"):
        sh(["docker", "pull", "-q", image], ok=(0,))
        tar = b.path(re.sub(r"\W", "-", image) + ".tar")
        sh(["docker", "save", image, "-o", tar], ok=(0,))
        listed = b.vw("image", tar, "--list")[1]
        need(len(listed.splitlines()) > 20 and not re.search(r"(?m)^(ERR|NOT CHECKED|ERROR)", listed), "%s: no package list" % image)
        out = b.vw("image", tar, ok=(0, 1, 2))[1]
        need(not re.search(r"(?m)^ERR", out), "%s: the scan reported an error" % image)
        notes.append("%s %d" % (image, len(re.findall(r"(?m)^FIND", out))))
    need(any(not n.endswith(" 0") for n in notes), "no finding in any of three old images")
    return "real images, findings: " + ", ".join(notes)


def registry_pull(b):
    b.on("registry-pull")
    rc, out = b.vw("image", "--pull", "alpine:3.19", "--list", ok=(0, 2))
    need("musl" in out and not re.search(r"(?m)^ERR", out), "the pulled image gave no clean package list")
    if rc:
        raise Narrow("real pull works, but the command ends with 2 (not checked) even on success")
    return "real pull of a public image"


def docker_audit(b):
    env = {"VORWATCH_OFFLINE": "true", "VORWATCH_SW_SCAN": "false", "VORWATCH_ROOTKIT_SCAN": "false",
           "VORWATCH_PKGVERIFY": "false", "VORWATCH_PERMS": "false", "VORWATCH_APP_DIRS": b.dir, "VORWATCH_LIB_ROOTS": b.dir}
    b.vw("baseline", ok=(0, 1), env=env)
    b.vw("check", ok=(0, 1), env=env)
    name = "vw-score-risky"
    sh(["docker", "run", "-d", "--name", name, "--privileged", "-p", "0.0.0.0:18099:80",
        "-v", "/var/run/docker.sock:/var/run/docker.sock", "alpine:3.20", "sleep", "900"], ok=(0,))
    try:
        b.vw("check", "--now", ok=(0, 1), env=env)
        with open(os.path.join(b.env["VORWATCH_DIR"], "alerts.log")) as f:
            log = f.read()
        for words in (name + " runs privileged", name + " can control Docker", "to the whole network"):
            need(words in log, "no alert for: " + words.replace(name, "a container that"))
    finally:
        sh(["docker", "rm", "-f", name])
    return "privileged, socket and open port alerts on a real container"


def job_watch(b):
    """real systemd timers and a real cron table made here: the failing, stopped, missing and passed-over ones are named, the good one is not"""
    units = "/run/systemd/system/vw-score-%s"
    try:
        for name, run in (("good", "/bin/true"), ("bad", "/bin/false"), ("off", "/bin/true")):
            sh(["sudo", "tee", units % name + ".service"], stdin="[Service]\nType=oneshot\nExecStart=%s\n" % run, ok=(0,))
            sh(["sudo", "tee", units % name + ".timer"], stdin="[Timer]\nOnActiveSec=1\nOnUnitActiveSec=1h\nAccuracySec=1\n", ok=(0,))
        sh(["sudo", "tee", "/etc/cron.d/vw-score.cron"], stdin="0 3 * * * root /bin/true vw-score-dotted\n", ok=(0,))
        sh(["sudo", "systemctl", "daemon-reload"], ok=(0,))
        sh(["sudo", "systemctl", "start", "vw-score-good.timer", "vw-score-bad.timer"], ok=(0,))
        time.sleep(8)
        jobs = [{"name": n, "timer": "vw-score-%s.timer" % n} for n in ("good", "bad", "off", "none")]
        jobs += [{"name": "dotted", "cron": "vw-score-dotted"}, {"name": "fresh", "marker": b.put("ok", "")}, {"name": "gone", "marker": b.path("no")}]
        os.chmod(b.put("jobs.json", json.dumps({"max_age_hours": 26, "jobs": jobs})), 0o600)
        out = b.vw("jobs", env={"VORWATCH_JOBS_CONFIG": b.path("jobs.json")})[1]
    finally:
        sh(["sudo", "systemctl", "stop", "vw-score-good.timer", "vw-score-bad.timer"])
        sh(["sudo", "rm", "-f", "/etc/cron.d/vw-score.cron"] + [units % n + end for n in ("good", "bad", "off") for end in (".timer", ".service")])
        sh(["sudo", "systemctl", "daemon-reload"])
        sh(["sudo", "systemctl", "reset-failed", "vw-score-bad.service"])
    for words in ("\tbad\tits last run failed (exit-code 1)", "\toff\tvw-score-off.timer is not running", "\tnone\tvw-score-none.timer does not exist",
                  "\tdotted\tcron does not read", "\tgone\tits marker file does not exist", "good: last run ended well", "fresh: last good run"):
        need(words in out, "not told: " + words.replace("\t", " ").strip())
    need(out.count("FIND\t") == 5, "a healthy job was reported")
    return "real systemd timers and a real cron table: 5 broken jobs named, 2 healthy ones quiet"


def open_databases(b):
    """a container port that looks like Redis, published to every network, beside the same one on 127.0.0.1"""
    names = ("vw-score-open", "vw-score-closed")
    try:
        for name, where in zip(names, ("0.0.0.0:16379", "127.0.0.1:16380")):
            sh(["docker", "run", "-d", "--name", name, "-p", where + ":6379", "alpine:3.20", "sleep", "300"], ok=(0,))
        out = b.vw("exposed", ok=(0, 2))[1]
    finally:
        sh(["docker", "rm", "-f", *names])
    need("Redis (port 16379, Docker container vw-score-open)" in out, "a published Redis port was not named")
    need("vw-score-closed" not in out, "a port on 127.0.0.1 was reported")
    return "a published container port named, its 127.0.0.1 twin quiet"


def server_checks(b):
    work = tempfile.mkdtemp(prefix="vw-e2e-", dir="/tmp")
    os.rmdir(work)
    out = sh(["sudo", "bash", os.path.join(ROOT, "tests", "linux-e2e.sh"), "--sandbox", work, "--new", ROOT],
             ok=(0,), timeout=1200)[1]
    tail = re.findall(r"passed (\d+), failed (\d+), skipped (\d+)", out)
    need(tail and tail[-1][1] == "0" and int(tail[-1][0]) > 0, "the end-to-end run did not report zero failures")
    return "root end-to-end run: %s passed, %s failed, %s skipped" % tail[-1]


def account_audit(b):
    """a made-up server with planted accounts, and the same server set up well"""
    def server(name, passwd, shadow, sudo, sshd):
        root = b.path(name)
        for path, text in (("etc/passwd", passwd), ("etc/shadow", shadow), ("etc/sudoers", sudo), ("etc/ssh/sshd_config", sshd),
                           ("etc/group", "sudo:x:27:amy\n"), ("var/log/auth.log", "")):
            b.put(name + "/" + path, text)
        return sh([sys.executable, os.path.join(BIN, "vorwatch-iam")], env=dict(b.env, VORWATCH_SYS_ROOT=root), ok=(0,))[1]
    base = "root:x:0:0::/root:/bin/bash\namy:x:1000:1000::/home/amy:/bin/bash\n"
    bad = server("bad", base + "extra:x:0:0::/root:/bin/sh\nopen::1002:1002::/home/open:/bin/sh\n", "root:!:1::\namy:$6$x:1::\nextra:!:1::\n",
                 "amy ALL=(ALL) NOPASSWD: ALL\n", "PasswordAuthentication yes\n")
    good = server("good", base, "root:!:1::\namy:!:1::\n", "%sudo ALL=(ALL) ALL\n", "PasswordAuthentication no\nUsePAM yes\nAuthenticationMethods publickey,keyboard-interactive\n")
    for want in ("extra has root rights", "open has an empty password", "without a password", "without a second step"):
        need(want in bad, "a planted account problem was missed: " + want)
    need("FIND\t" not in good and "OK\t" in good, "a well set up server was reported")
    return "four planted problems found, none on the clean twin"


def unusual_logins(b):
    """the first check learns; a new network and a flood of failures are told once, with the address shortened"""
    log, now = b.path("server/var/log/auth.log"), int(time.time()) // 3600 * 3600
    line = lambda hour, text: time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(now - hour * 3600)) + " box sshd[1]: " + text + "\n"
    login = "Accepted password for amy from %s port 1 ssh2"
    b.put("server/var/log/auth.log", "".join(line(h, login % "192.0.2.7") for h in range(48, 0, -1)))
    watch = lambda: sh([sys.executable, os.path.join(BIN, "vorwatch-logins"), "--watch"],
                       env=dict(b.env, VORWATCH_SYS_ROOT=b.path("server")), ok=(0,))[1].strip()
    need(watch() == "" and watch() == "", "ordinary sign-ins were reported")
    with open(log, "a", encoding="utf-8") as f:
        f.write(line(0, "Failed password for invalid user x from 198.51.100.9 port 1 ssh2") * 500 + line(0, login % "203.0.113.77"))
    out = watch()
    need("amy signed in" in out and "203.0.113.x" in out and "sudden rise" in out, "a planted sign-in or rise was missed")
    need("203.0.113.77" not in out and watch() == "", "a full address was shown, or the same thing was told twice")
    return "a new network and a rise in failures told once, address shortened"


def end_of_life(b):
    out = no_crash("vorwatch-eolscan", sh([sys.executable, os.path.join(BIN, "vorwatch-eolscan")], env=b.env, ok=(0,)))[1]
    errors = re.findall(r"(?m)^ERR\t(.*)$", out)
    need(not errors, "the live end-of-life lookup had an error: " + "; ".join(errors)[:300])
    need(re.search(r"(?m)^STAT\t[1-9]", out), "the end-of-life scan detected no tool")
    return "live end-of-life lookup"


def mail_dns(b):
    b.on("dns-mail")
    out = b.vw("cloud", "dns", ok=(0, 1), env={"VORWATCH_MAIL_DOMAINS": "github.com"})[1]
    need(not re.search(r"(?m)^ERR", out) and "mail records of github.com" in out, "the live DNS check had an error")
    return "live SPF and DMARC lookup"


def own_domain(b):
    """registration, DNS and mail records of a domain you name, asked for real. Without one nobody's domain is looked up"""
    name = os.environ.get("VORWATCH_PARITY_DOMAIN", "").strip().lower()
    if not name:
        raise Narrow("its own tests pass, on stand-in servers; set VORWATCH_PARITY_DOMAIN to your own domain to ask for real")
    for service in ("domain-dns", "domain-rdap", "dns-mail"):
        b.on(service)
    own = {"VORWATCH_DOMAINS": name, "VORWATCH_MAIL_DOMAINS": name}
    out = b.vw("cloud", "domain", ok=(0, 1), env=own)[1] + b.vw("cloud", "dns", ok=(0, 1), env=own)[1]
    need(not re.search(r"(?m)^ERR", out), "the live domain check had an error")
    for words in ("registration of %s: ends on 20" % name, "DNS of %s: 2 host name(s)" % name, "mail records of %s: SPF" % name):
        need(words in out, "the live domain check did not say: " + words)
    return "live registration, DNS and mail lookup of the domain that was named; problems are found on stand-in servers only"


def subdomains(b):
    b.on("ct")
    out = b.vw("cloud", "ct", ok=(0, 1, 2), env={"VORWATCH_DOMAINS": "example.com"})[1]
    need(re.search(r"certificates for example\.com: [1-9]\d* name", out), "neither certificate source gave a name")
    return "live certificate record lookup"


def custom_flows(b):
    def records(lang, source, sink, package=None):
        rows = [{"lang": lang, "role": "source", "call": source},
                {"lang": lang, "role": "sink", "call": sink, "class": "command", "arg": 0}]
        return json.dumps({"records": [dict(r, package=package) if package else r for r in rows]})

    cases = {"js": (records("js", "readTicket", "runJob", "corp"), "a.js", 3,
                    "const corp = require('corp');\nfunction f() {\n  corp.runJob(corp.readTicket());\n}\n", "corp.readTicket()"),
             "go": (records("go", "corp.ReadTicket", "corp.RunJob"), "a.go", 4,
                    "package a\nimport \"corp\"\nfunc f() {\n\tcorp.RunJob(corp.ReadTicket())\n}\n", "corp.ReadTicket()"),
             "ruby": (records("ruby", "Corp.read_ticket", "Corp.run_job"), "a.rb", 2,
                      "def f\n  Corp.run_job(Corp.read_ticket)\nend\n", "Corp.read_ticket"),
             "php": (records("php", "read_ticket", "run_job"), "a.php", 3, "<?php\nfunction f() {\n  run_job(read_ticket());\n}\n",
                     "read_ticket()")}
    for lang, (rec, name, line, code, source) in cases.items():
        recs = b.put(lang + ".json", rec)
        b.put("%s/%s" % (lang, name), code)
        rc, out = b.vw("userflow", recs, b.path(lang), ok=(0, 1, 2))
        need(rc == 1 and [f[2] for f in find_lines(out)] == ["%s:%d" % (name, line)], "the %s flow was not found" % lang)
        b.put("%s-clean/%s" % (lang, name), code.replace(source, "'job'" if lang != "go" else '"job"'))
        rc, out = b.vw("userflow", recs, b.path(lang + "-clean"), ok=(0, 1, 2))
        need(rc == 0 and not find_lines(out), "a %s call with no source was reported" % lang)
    return "JavaScript, Go, Ruby and PHP flows found"


def dashboard(b):
    sh(["cargo", "test", "--locked"], cwd=os.path.join(ROOT, "ui"), ok=(0,), timeout=1500)
    return "dashboard tests pass"


def build_ui():
    sh(["cargo", "build", "--release", "--locked"], cwd=os.path.join(ROOT, "ui"), ok=(0,), timeout=1500)
    return os.path.join(ROOT, "ui", "target", "release", "vorwatch-ui")


def http(url, headers=None):
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
                urllib.request.Request(url, headers=headers or {}), timeout=10) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, ""
    except OSError:
        return 0, ""


def sso_proxy(b):
    ui = build_ui()
    if not shutil.which("nginx"):
        sh(["sudo", "apt-get", "install", "-y", "-q", "nginx"], ok=(0,))
    data = b.env["VORWATCH_DIR"]
    viewer = "u" + secrets.token_hex(6)   # a name no page holds by chance ("ada" is inside "metadata")
    for name, role in (("root-admin", "admin"), (viewer, "viewer")):   # the first user must be an admin
        sh([ui, "user", "add", name, "--role", role, "--data", data], stdin=secrets.token_hex(16) + "\n", ok=(0,))
    shared = secrets.token_hex(20)
    app = subprocess.Popen([ui, "--data", data, "--port", "7878", "--allow-host", "localhost:8088"],
                           env=dict(b.env, VORWATCH_UI_PROXY_HEADER="X-Remote-User", VORWATCH_UI_PROXY_SECRET=shared),
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    conf = b.put("nginx.conf", """pid %s;
error_log %s;
events {}
http { access_log off;
  server { listen 127.0.0.1:8088; location / {
    proxy_pass http://127.0.0.1:7878;
    proxy_set_header Host $http_host;
    proxy_set_header X-Remote-User %s;
    proxy_set_header X-Vorwatch-Proxy-Secret %s;
  } } }
""" % (b.path("nginx.pid"), b.path("nginx.err"), viewer, shared))
    try:
        sh(["sudo", "nginx", "-c", conf], ok=(0,))
        time.sleep(2)
        code, page = http("http://localhost:8088/")
        need(code == 200 and viewer in page, "the signed-in page did not come through the proxy (HTTP %d)" % code)
        direct = http("http://127.0.0.1:7878/", {"X-Remote-User": viewer})[1]
        need(viewer not in direct, "a request that skipped the proxy was signed in")
    finally:
        app.terminate()
        sh(["sudo", "nginx", "-c", conf, "-s", "stop"])
    return "real nginx signs a user in; a direct request is not signed in"


def public_files(b):
    """a real nginx serving a site folder: the files it hands out are proven, guarded addresses are not reported"""
    if not shutil.which("nginx"):
        sh(["sudo", "apt-get", "install", "-y", "-q", "nginx"], ok=(0,))
    planted = [".env", "wp-config.php.bak", "assets/js/app.js.map", "uploads/2026/export.sql", "uploads/site.zip", "logs/error.log"]
    value = secrets.token_hex(12)
    for name in ["index.html", "assets/css/site.css", "uploads/2026/photo.jpg", "admin/index.html"]:
        b.put("srv/shop/public/" + name, "page\n")
    for name in planted + [".git/config"]:
        b.put("srv/shop/public/" + name, "DB_PASSWORD=%s\n" % value)
    b.put("srv/shop/.env", "DB_PASSWORD=%s\n" % value)   # beside the web folder, not in it
    base = "http://127.0.0.1:8089"
    b.put("etc/nginx/sites-enabled/shop", "server {\n  listen 8089;\n  root /srv/shop/public;\n}\n")
    conf = b.put("shop.conf", """pid %s;
error_log %s;
events {}
http { access_log off;
  server { listen 127.0.0.1:8089; root %s;
    location /.git { return 403; }
    location = /wp-admin/ { return 302 /wp-login.php; }
    location = /staff/ { return 401; }
    location = /phpmyadmin/ { return 403; }
  } }
""" % (b.path("shop.pid"), b.path("shop.err"), b.path("srv", "shop", "public")))
    sh(["sudo", "nginx", "-c", conf], ok=(0,))
    try:
        time.sleep(2)
        need(http(base + "/index.html")[0] == 200, "nginx did not serve the site")
        env = dict(b.env, VORWATCH_SYS_ROOT=b.dir, VORWATCH_APP_DIRS=b.path("srv"), VORWATCH_WEB_ROOTS="",
                   VORWATCH_APP_EXTERNAL="false", VORWATCH_APP_LOGS="false",
                   VORWATCH_ADMIN_URLS=" ".join(base + p for p in ("/admin/", "/wp-admin/", "/staff/", "/phpmyadmin/")))
        out = no_crash("vorwatch-appscan", sh([sys.executable, os.path.join(BIN, "vorwatch-appscan")], env=env, ok=(0, 1, 2)))[1]
    finally:
        sh(["sudo", "nginx", "-c", conf, "-s", "stop"])
    finds = [line.split("\t") for line in out.splitlines() if line.startswith("FIND\t")]
    files = {f[3].replace(os.sep, "/").split("/srv/shop/", 1)[-1]: f for f in finds if f[1] == "files"}
    need(sorted(files) == sorted("public/" + n for n in planted + [".git"]), "the public files found are not the planted ones")
    need(all("PROVEN" in files["public/" + n][7] for n in planted), "a served file was not proven")
    need("PROVEN" not in files["public/.git"][7], "a refused address was reported as served")
    need([f[3] for f in finds if f[1] == "admin"] == [base + "/admin/"], "the open admin address was not the only one reported")
    need(value not in out, "a planted value was printed")
    return "real nginx serving a site folder: served files proven, one open admin address found"


def signatures(b):
    need(shutil.which("cosign"), "cosign is not installed")
    env = dict(b.env, COSIGN_PASSWORD="")
    sh(["cosign", "generate-key-pair"], cwd=b.dir, env=env, ok=(0,))
    key, pub = b.path("cosign.key"), b.path("cosign.pub")
    release, sig = b.put("release.bin", "release\n"), b.path("release.sig")
    sh(["cosign", "sign-blob", "--yes", "--key", key, "--tlog-upload=false", "--output-signature", sig, release], env=env, ok=(0,))
    b.on("signature-verify")
    check = ["verify", "release", release, "--signature", sig, "--key", pub, "--no-tlog"]
    b.vw(*check)
    b.put("release.bin", "changed\n")
    need(b.vw(*check, ok=(1, 2))[0] == 1, "a changed file still verified")
    sh(["docker", "run", "-d", "--name", "vw-score-reg", "-p", "127.0.0.1:5000:5000", "registry:2"], ok=(0,))
    try:
        time.sleep(3)
        ref = "localhost:5000/demo:1"
        sh(["docker", "pull", "-q", "alpine:3.20"], ok=(0,))
        sh(["docker", "tag", "alpine:3.20", ref], ok=(0,))
        sh(["docker", "push", "-q", ref], ok=(0,))
        image = ["verify", "image", ref, "--key", pub, "--no-tlog"]
        need(b.vw(*image, ok=(1, 2))[0] != 0, "an unsigned image verified")
        sh(["cosign", "sign", "--yes", "--key", key, "--tlog-upload=false", ref], env=env, ok=(0,))
        b.vw(*image)
    finally:
        sh(["docker", "rm", "-f", "vw-score-reg"])
    return "real cosign: signed file and image pass, changed and unsigned do not"


def tracee(b):
    if not shutil.which("strace"):
        sh(["sudo", "apt-get", "install", "-y", "-q", "strace"], ok=(0,))
    out_dir = b.path("tracee")
    os.makedirs(out_dir)
    log = os.path.join(out_dir, "events.json")
    sh(["docker", "run", "-d", "--name", "vw-score-tracee", "--privileged", "--pid=host", "--cgroupns=host",
        "-v", "/etc/os-release:/etc/os-release-host:ro", "-e", "LIBBPFGO_OSRELEASE_FILE=/etc/os-release-host",
        "-v", out_dir + ":/out", TRACEE, "--events", "anti_debugging", "--output", "json:/out/events.json"], ok=(0,))
    try:
        for _ in range(12):
            time.sleep(5)
            sh(["strace", "-f", "-o", os.devnull, "true"])
            if os.path.exists(log) and os.path.getsize(log):
                break
        if not (os.path.exists(log) and os.path.getsize(log)):
            print(sh(["docker", "logs", "vw-score-tracee"])[1][-3000:])
        need(os.path.exists(log) and os.path.getsize(log), "Tracee wrote no events on this runner")
        sh(["sudo", "chmod", "-R", "a+rX", out_dir])
        out = b.vw("tracee", log, ok=(0, 1), env={"VORWATCH_TRACEE_LOG": log, "VORWATCH_TRACEE_MIN": "low"})[1]
        need(re.search(r"(?im)^FIND\ttracee\t.*debug", out), "the detection was not reported")
    finally:
        sh(["docker", "rm", "-f", "vw-score-tracee"])
    return "a capture from a running Tracee was read"


def personal_data(b):
    def luhn_card(prefix):
        body = prefix + pick("0123456789", 15 - len(prefix))
        for c in "0123456789":
            d = [int(x) for x in body + c]
            if sum(x if i % 2 == 0 else x * 2 - 9 * (x > 4) for i, x in enumerate(reversed(d))) % 10 == 0:
                return body + c

    one, two = luhn_card("4539"), luhn_card("52")
    routing = []
    while len(routing) < 3:
        d = "0" + str(1 + len(routing)) + pick("0123456789", 6)
        for c in "0123456789":
            if sum(int(x) * w for x, w in zip(d + c, (3, 7, 1) * 3)) % 10 == 0 and len(set(d + c)) > 2:
                routing.append(d + c)
    code = pick("123456789", 3)
    b.put("d/a.csv", "card," + one + "\ncvv=" + code + "\n")
    b.put("d/b.log", "paid " + one + " ok\n")
    b.put("d/swipe.log", "read ;" + two + "=" + "2912101" + pick("0123456789", 6) + "?\n")
    b.put("d/bank.csv", "".join("routing_number," + r + "\n" for r in routing))
    out = b.vw("data", b.path("d"), ok=(1,))[1]
    for name, what in (("a.csv", "payment card numbers (also in 1 other file)"), ("b.log", "payment card numbers (also in 1 other file)"),
                       ("a.csv", "card security codes"), ("swipe.log", "card magnetic stripe data"), ("bank.csv", "US bank routing numbers")):
        need(any(name in line and what in line for line in out.splitlines()), "%s: %s not reported" % (name, what))
    need(not any(v in out for v in [one, two, "cvv=" + code] + routing), "a value was printed")
    # national numbers: the last digits are worked out here, not by the tool under test
    digits = lambda n: "9" + pick("0123456789", n - 1)
    weigh = lambda d, weights: sum(int(c) * w for c, w in zip(d, weights))

    def snils():
        d = digits(9)
        return "%s-%s-%s %02d" % (d[:3], d[3:6], d[6:], weigh(d, range(9, 0, -1)) % 101 % 100)

    def my_number():
        d = digits(11)
        rest = weigh(d, (6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2)) % 11
        return d + str(0 if rest < 2 else 11 - rest)

    def ahv():
        d = "756" + digits(9)
        d += str(-weigh(d, (1, 3) * 6) % 10)
        return "%s.%s.%s.%s" % (d[:3], d[3:7], d[7:11], d[11:])

    made = {"snils": ("SNILS", snils), "my_number": ("My Number", my_number), "ahv": ("AHV", ahv)}
    hidden = []
    for word, (_, make) in made.items():
        values = [make() for _ in range(6)]
        hidden += values
        wrong = [v[:-1] + str((int(v[-1]) + 1) % 10) for v in values]
        b.put("ids/%s.csv" % word, word + "\n" + "\n".join(values) + "\n")
        b.put("wrong/%s.csv" % word, word + "\n" + "\n".join(wrong) + "\n")
    names = ["%s%s" % (pick("ABCDEFGH", 1), pick("abcdefgh", 9)) for _ in range(6)]
    hidden += names
    b.put("ids/patients.sql", "CREATE TABLE patients (id int, first_name text, diagnosis text);\nINSERT INTO patients VALUES " +
          ", ".join("(%d, '%s', 'asthma')" % (i, n) for i, n in enumerate(names)) + ";\n")
    out = b.vw("data", b.path("ids"), ok=(1,))[1]
    for name, what in [(w + ".csv", kind) for w, (kind, _) in made.items()] + [("patients.sql", "names of people"), ("patients.sql", "health data")]:
        need(any(name in line and what in line for line in out.splitlines()), "%s: %s not reported" % (name, what))
    need(not any(v in out for v in hidden), "a value was printed")
    b.vw("data", b.path("wrong"), ok=(0,))
    return "made-up cards, stripe, routing and national numbers, names and health data in a dump found, wrong check digits quiet, values hidden"


# ---------------------------------------------------------------- planted and clean inputs through the real commands

def ci_run(b, name, files, *extra):
    """vorwatch ci on a made folder: (exit code, findings, report folder)"""
    for rel, text in files.items():
        b.put("%s/%s" % (name, rel), text)
    out_dir = b.path("out-" + name)
    rc = b.vw("ci", b.path(name), "--out", out_dir, *extra, ok=(0, 1, 2))[0]
    return rc, report(os.path.join(out_dir, "vorwatch-triage.json"), "findings"), out_dir


def paths_found(found):
    return {str(e.get("path", "")).split(":")[0] for e in found}


def planted_and_clean(b, bad, good):
    for rel in bad:
        need(rel in paths_found(ci_run(b, "bad-" + re.sub(r"\W", "-", rel), {rel: bad[rel]})[1]), "%s: the planted fault was not found" % rel)
        need(not ci_run(b, "good-" + re.sub(r"\W", "-", rel), {rel: good[rel]})[1], "%s: the clean file was flagged" % rel)


def service_files(b):
    planted_and_clean(b, {"Dockerfile": "FROM alpine:latest\nUSER root\nRUN curl http://x.invalid/i.sh | sh\n",
                          "docker-compose.yml": "services:\n  a:\n    image: alpine:3.20\n    privileged: true\n"},
                      {"Dockerfile": "FROM alpine:3.20\nUSER nobody\nHEALTHCHECK CMD true\n",
                       "docker-compose.yml": "services:\n  a:\n    image: alpine:3.20\n    user: nobody\n"})
    return "planted Dockerfile and compose faults found through ci, clean ones quiet (nginx, systemd: tests only)"


def cluster_files(b):
    planted_and_clean(b, {"pod.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: a\nspec:\n  containers:\n  - name: a\n    image: a:1\n    securityContext:\n      privileged: true\n",
                          "main.tf": 'resource "aws_security_group" "a" {\n  ingress {\n    from_port = 22\n    to_port = 22\n    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'},
                      {"pod.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\ndata:\n  a: b\n",
                       "main.tf": 'variable "name" {\n  type = string\n}\n'})
    return "planted pod and Terraform faults found through ci, clean ones quiet"


def tool(name):
    path = shutil.which(name)
    if not path:
        raise Narrow("the real %s is not on this computer, so nothing was compared with it" % name)
    return path


def template_files(b):
    """planted faults behind functions, conditions and modules; then the same samples through the real helm and bicep"""
    sys.path.insert(0, os.path.join(ROOT, "parity"))
    import template_samples as ts
    rc, found, _ = ci_run(b, "chart", {"web/" + k: v for k, v in ts.CHART.items()})
    seen = paths_found(found)
    for name in ("templates/deploy.yaml", "templates/sides.yaml", "charts/cache/templates/pod.yaml"):
        need("web/" + name in seen, "%s: the planted fault was not found" % name)
    for name in ("templates/quiet.yaml", "charts/old/templates/pod.yaml"):
        need("web/" + name not in seen, "%s: a part that is switched off was reported" % name)
    planted_and_clean(b, {"stack.yaml": ts.CFN % "prod"}, {"stack.yaml": ts.CFN % "dev"})
    files = {"main.bicep": ts.BICEP, "modules/registry.bicep": ts.BICEP_MODULE}
    need("main.bicep" in paths_found(ci_run(b, "bicep-bad", files, "--allow-incomplete")[1]), "main.bicep: the planted fault was not found")
    files["main.bicep"] = ts.BICEP.replace("string = 'prod'", "string = 'dev'").replace("enableNonSslPort: true", "enableNonSslPort: false")
    need(not ci_run(b, "bicep-good", files, "--allow-incomplete")[1], "main.bicep: the clean file was flagged")

    conf = helper("vorwatch-confscan")
    tpl, read = conf.tpl, conf.yaml_reader().yaml_docs
    lib = tpl.side("vorwatch-chart")
    chart = dict(ts.CHART)
    for i, (text, _) in enumerate(ts.ROWS):
        chart["rows/%d.txt" % i], chart["templates/row-%d.yaml" % i] = text, ts.ROW_FILE % (i, i)
    for name, text in chart.items():
        b.put("whole/" + name, text)
    out = subprocess.run([tool("helm"), "template", lib.RELEASE, b.path("whole"), "--namespace", lib.SPACE_NAME, "--kube-version", lib.KUBE], stdin=subprocess.DEVNULL,
                         capture_output=True, text=True, timeout=120)
    need(out.returncode == 0, "helm could not render the sample chart: " + out.stderr[-400:])

    def documents(texts):
        return sorted(json.dumps(d, sort_keys=True) for t in texts for d in read(t) if d)
    ours = []
    for name in chart:
        if re.search(r"(?:^|/)templates/.*\.yaml$", name):
            ours += [text for text, _ in lib.render_file(b.path("whole", *name.split("/")), chart[name], tpl.chart_values)[0]]
    mine, theirs = documents(ours), documents([out.stdout])
    wrong = [d for d in theirs if d not in mine][:3] + [d for d in mine if d not in theirs][:3]
    need(not wrong, "helm renders this chart differently: " + " | ".join(wrong)[:900])

    # the same through the optional helm setting, which takes no packed subcharts
    simple = {k: v for k, v in chart.items() if not k.endswith((".tgz", "pid.yaml"))}
    simple["Chart.yaml"] = simple["Chart.yaml"].replace("- name: packed\n  version: 1.x\n", "")
    for name, text in simple.items():
        b.put("simple/" + name, text)
    with open(os.path.realpath(tool("helm")), "rb") as f:
        os.environ.update(VORWATCH_HELM=os.path.realpath(tool("helm")), VORWATCH_HELM_SHA256=hashlib.sha256(f.read()).hexdigest())
    try:
        got = tpl.helm_render(b.path("simple"))
    except ValueError as e:
        raise Failed("the optional helm setting: %s" % e)
    finally:
        os.environ.pop("VORWATCH_HELM"), os.environ.pop("VORWATCH_HELM_SHA256")
    need("privileged: true" in got.get("templates/deploy.yaml", ""), "the optional helm setting rendered nothing")

    for name, text in (("main.bicep", ts.BICEP), ("modules/registry.bicep", ts.BICEP_MODULE)):
        b.put("real/" + name, text)
    main = b.path("real", "main.bicep")
    out = subprocess.run([tool("bicep"), "build", main, "--stdout"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300)
    need(out.returncode == 0, "bicep could not build the sample: " + out.stderr[-400:])
    del tpl.UNSURE[:]
    ours, theirs = ({k for k, _ in rules(text, main)} for rules, text in ((tpl.bicep, ts.BICEP), (tpl.arm, out.stdout)))
    need(ours == theirs == {tpl.PUBLIC, tpl.AUTH} and not tpl.UNSURE, "bicep's own output gives other findings: %s and %s, %s" % (sorted(ours), sorted(theirs), tpl.UNSURE))
    return "%d documents equal to what the real helm renders; a Bicep file and its real ARM output give the same findings" % len(mine)


def helper(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def workflow_files(b):
    path = ".github/workflows/a.yml"
    planted_and_clean(b, {path: "on: pull_request_target\npermissions: write-all\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n    - uses: actions/checkout@v4\n      with:\n        ref: ${{ github.event.pull_request.head.sha }}\n    - run: echo ${{ github.event.pull_request.title }}\n"},
                      {path: "on: push\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n    - run: echo hello\n"})
    return "a planted workflow is found through ci, a clean one is quiet"


def merge_gate(b):
    base = b.path("base.json")
    old = {"old.py": "key = '%s'\n" % fake_key()}
    need(ci_run(b, "repo", old, "--fail-on", "HIGH")[0] == 1, "a planted key did not fail the gate")
    ci_run(b, "repo", old, "--write-baseline", base)
    need(ci_run(b, "repo", old, "--fail-on", "HIGH", "--baseline", base)[0] == 0, "an old finding failed the gate")
    rc, found, _ = ci_run(b, "repo", {"new.py": "key = '%s'\n" % fake_key()}, "--fail-on", "HIGH", "--baseline", base)
    need(rc == 1 and "new.py" in paths_found(found), "a new finding did not fail the gate")
    return "old finding passes, new one fails"


def report_formats(b):
    out = ci_run(b, "repo", {"a.py": "key = '%s'\n" % fake_key()})[2]
    with open(os.path.join(out, "vorwatch.sarif"), encoding="utf-8") as f:
        sarif = json.load(f)
    need(sarif.get("version") == "2.1.0" and sarif.get("runs"), "not a SARIF 2.1.0 file")
    run = sarif["runs"][0]
    rules = {r.get("id") for r in run.get("tool", {}).get("driver", {}).get("rules", [])}
    need(run.get("results") and all(r.get("ruleId") in rules and r.get("message", {}).get("text")
                                    and r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "a.py"
                                    for r in run["results"]), "a SARIF result lacks its rule, text or file")
    found = report(os.path.join(out, "gl-secret-detection-report.json"), "vulnerabilities")
    need(found and all(v.get("id") and v.get("identifiers") and v.get("location", {}).get("file") == "a.py" for v in found),
         "a GitLab finding lacks its id, identifiers or file")
    return "planted key in SARIF and GitLab fields (no schema validation)"


def comment_from_scan(b):
    out = ci_run(b, "repo", {"a.py": "key = '%s'\n" % fake_key()})[2]
    sarif = os.path.join(out, "vorwatch.sarif")
    for name, changed, want in (("in", "a.py\n", True), ("out", "other.py\n", False)):
        text = b.vw("pr-comment", sarif, "--changed", b.put(name, changed))[1]
        need(("a.py" in text) == want, "the comment does not follow the changed files")
    return "comment text made from a real scan; nothing is posted"


SCAN_LINES = "STAT\tnpm\t2\t1\nFIND\tnpm\tlodash\t4.17.15\tCVE-2020-0001\tHIGH\t-\t/srv/a\t\n" \
             "FIND\tnpm\tkeep\t1.0.0\tCVE-2020-0009\tHIGH\t-\t/srv/a\t\nOK\tcomplete\n"


def set_aside(b, how, *args):
    """the judged finding leaves the filtered scan, the other stays"""
    def filtered():
        return b.vw("triage", "filter", b.put("scan.txt", SCAN_LINES), ok=(0, 1, 2))[1]
    need("lodash" in filtered(), "the finding is missing before any decision")
    b.vw("triage", *args, ok=(0, 1))
    out = filtered()
    need("lodash" not in out and "keep" in out, "%s did not set aside exactly one finding" % how)
    return "%s sets aside its finding and no other" % how


def vex_applied(b):
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5",
           "components": [{"bom-ref": "l", "type": "library", "name": "lodash", "version": "4.17.15", "purl": "pkg:npm/lodash@4.17.15"}],
           "vulnerabilities": [{"id": "CVE-2020-0001", "affects": [{"ref": "l"}],
                                "analysis": {"state": "not_affected", "justification": "code_not_reachable", "detail": "d"}}]}
    return set_aside(b, "CycloneDX VEX", "import-vex", b.put("v.cdx.json", json.dumps(doc)))


def openvex_applied(b):
    doc = {"@context": "https://openvex.dev/ns/v0.2.0", "statements": [
        {"vulnerability": {"name": "CVE-2020-0001"}, "status": "not_affected",
         "justification": "vulnerable_code_not_in_execute_path", "products": ["pkg:npm/lodash@4.17.15"]}]}
    return set_aside(b, "OpenVEX", "import-vex", b.put("v.json", json.dumps(doc)))


def ignore_applied(b):
    listed = b.vw("triage", b.put("scan.txt", SCAN_LINES), ok=(0, 1))[1]
    ident = re.search(r"(?s)lodash(?:(?!keep).)*?\[(v[0-9a-f]+)\]", listed)
    need(ident, "the finding has no id in the list")
    return set_aside(b, "ignore", "ignore", ident.group(1), "--days", "5", "--reason", "check")


def sboms(b):
    lock = {"name": "d", "lockfileVersion": 3, "packages": {"": {"name": "d"}, "node_modules/lodash": {"version": "4.17.21"}}}
    b.put("app/package-lock.json", json.dumps(lock))
    b.put("app/requirements.txt", "django==2.0.0\n")
    b.put("app/Cargo.lock", '[[package]]\nname = "zorblib"\nversion = "1.2.3"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n')
    docs = {}
    for fmt in ("cyclonedx", "spdx"):
        out = b.path(fmt + ".json")
        # only the planted lockfiles: a runner's own thousand packages would use up the time limit
        b.vw("sbom", "--format", fmt, "--out", out, ok=(0, 1),
             env={"VORWATCH_LIB_ROOTS": b.path("app"), "VORWATCH_PAR_NO_PIP": "1"})
        with open(out, encoding="utf-8") as f:
            docs[fmt] = json.load(f)
    want = {("lodash", "4.17.21"), ("django", "2.0.0"), ("zorblib", "1.2.3")}
    cdx, spdx = docs["cyclonedx"], docs["spdx"]
    need(cdx.get("bomFormat") == "CycloneDX" and want <= {(c.get("name"), c.get("version")) for c in cdx.get("components", [])},
         "the CycloneDX file lacks a locked package")
    need(str(spdx.get("spdxVersion")).startswith("SPDX-2.") and want <= {(p.get("name"), p.get("versionInfo")) for p in spdx.get("packages", [])},
         "the SPDX file lacks a locked package")
    return "npm, pip and Cargo lockfiles read into CycloneDX and SPDX (no schema validation)"


def install_behaviour(b):
    b.put("bad/node_modules/a/package.json", json.dumps({"scripts": {"postinstall": "node s.js"}}))
    b.put("bad/node_modules/a/s.js", "const k=read(home+'/.ssh/id_rsa'); https.request(o).end(k)")
    b.put("good/node_modules/a/package.json", json.dumps({"scripts": {"test": "node s.js"}}))
    b.put("good/node_modules/a/s.js", "module.exports = 1")
    for name, want in (("bad", True), ("good", False)):
        out = no_crash("vorwatch-behave", sh([sys.executable, os.path.join(BIN, "vorwatch-behave")],
                                             env=dict(b.env, VORWATCH_PAR_ROOTS=b.path(name)), ok=(0, 1, 2)))[1]
        need(out.startswith("OK") and bool(find_lines(out)) == want, "the %s package was judged wrongly" % name)
    return "a planted install hook is found, a plain package is quiet"


@contextlib.contextmanager
def mock_api(answer):
    """a stand-in on this machine; yields (address, requests seen)"""
    seen = []

    class Handler(httpd.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            seen.append((self.command, self.path, body.decode()))
            data = json.dumps(answer(self.command, self.path)).encode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(data)

        do_POST = do_PATCH = do_PUT = do_DELETE = do_GET

    server = httpd.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield "http://127.0.0.1:%d" % server.server_port, seen
    finally:
        server.shutdown()
        server.server_close()


def cloudflare_stand_in(b):
    state = {}

    def answer(method, path):
        if "settings/" in path:
            return {"success": True, "result": {"value": state["weak" if state["bad"] else "good"][path.rsplit("/", 1)[1]]}}
        if "rulesets" in path:
            return {"success": True, "result": {"rules": [] if state["bad"] else [{"enabled": True, "action": "execute" if "managed" in path else "block"}]}}
        if path.split("?")[0].endswith(("/dnssec", "/universal/settings", "/bot_management")):
            good = not state["bad"]
            return {"success": True, "result": {"status": "active" if good else "disabled", "enabled": good, "fight_mode": good}}
        return {"success": True, "result": [{"type": "A", "name": "a.example.invalid", "proxiable": True, "proxied": not state["bad"]}]
                + ([] if state["bad"] else [{"type": "CAA", "name": "example.invalid"}])}

    state["weak"] = {"ssl": "flexible", "min_tls_version": "1.0", "always_use_https": "off", "tls_1_3": "off",
                     "automatic_https_rewrites": "off", "browser_check": "off", "security_level": "off", "development_mode": "on",
                     "security_header": {"strict_transport_security": {"enabled": False, "max_age": 0}}}
    state["good"] = {"ssl": "strict", "min_tls_version": "1.2", "always_use_https": "on", "tls_1_3": "on",
                     "automatic_https_rewrites": "on", "browser_check": "on", "security_level": "medium", "development_mode": "off",
                     "security_header": {"strict_transport_security": {"enabled": True, "max_age": 31536000}}}
    b.on("cf-posture")
    with mock_api(answer) as (base, seen):
        env = {"VORWATCH_CF_API_BASE": base, "VORWATCH_CF_API_TOKEN": "t", "VORWATCH_CF_ZONE_ID": "abc123"}
        for bad, count in ((True, 17), (False, 0)):
            state["bad"] = bad
            out = b.vw("cloud", "cloudflare", ok=(0, 1, 2), env=env)[1]
            need(not re.search(r"(?m)^ERR", out) and len(re.findall(r"cloudflare zone|a\.example\.invalid", "\n".join(
                l for l in out.splitlines() if re.search(r"HIGH|MEDIUM|LOW", l)))) == count, "the stand-in zone was judged wrongly")
        need(seen and all(m == "GET" for m, _, _ in seen), "something other than a read was sent")
    return "weak and strict stand-in zones judged, reads only (stand-in, not Cloudflare)"


def ticket_stand_in(b):
    made, private = [], [True]

    def answer(method, path):
        if method == "POST":
            made.append(path)
            return {"number": len(made)}
        if "issues?" in path:
            return []
        return {"private": private[0]}

    b.on("github-issues")
    alert = "CRITICAL: check message\n"
    helper = [sys.executable, os.path.join(BIN, "vorwatch-notify-more")]
    with mock_api(answer) as (base, seen):
        env = dict(b.env, VORWATCH_GITHUB_API_BASE=base, VORWATCH_GITHUB_ISSUES_REPO="me/ops",
                   VORWATCH_GITHUB_ISSUES_TOKEN="t", VORWATCH_NOTIFY_NAME="web1")
        private[0] = False
        sh(helper, env=env, stdin=alert, ok=(0,))
        need(not made, "an issue was opened in a public repository")
        private[0] = True
        sh(helper, env=env, stdin=alert, ok=(0,))
        sh(helper, env=env, stdin=alert, ok=(0,))
        need(made == ["/repos/me/ops/issues"], "one alert sent twice did not open exactly one issue")
        need(any("check message" in body for m, _, body in seen if m == "POST"), "the issue does not hold the alert")
    return "one issue on a stand-in, none for a public repository (stand-in, not GitHub or Jira)"


def hosted(host):
    """a public name such as api.groq.com; not an address, a bare name or a name for a private network"""
    host = str(host or "").lower().rstrip(".")
    return bool(re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]+", host)) and not re.search(
        r"(?:^|\.)(?:local|localhost|localdomain|internal|intranet|lan|home|corp|private|test|example|invalid|arpa)$", host)


def model_steps(b):
    """no model is asked here: the questions are built as the commands build them today, and compared with the newest saved
    live run, whose answers are judged again. When a question or a sample changes, the row drops until the run is repeated."""
    name = "model_check"
    loader = importlib.machinery.SourceFileLoader(name, os.path.join(ROOT, "parity", name + ".py"))
    mc = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(mc)
    try:
        asked = mc.questions(mc.Run("http://127.0.0.1:9/v1/chat/completions"))[0]
    except mc.Wrong as e:
        raise Failed(str(e))
    try:
        file, record = mc.newest_record()
        mc.check_record(record, asked)
        # a few lines of script on this machine can give the judged words: only a hosted model's run is counted here
        mc.need(record.get("host") not in ("", None, "this machine"), "the newest saved run was against a model on this machine, "
                "which a stand-in can pass")
        mc.need(hosted(record.get("host")), "the newest saved run names no public host: %s" % str(record.get("host"))[:80])
        mc.need(file[len("model-check-"):-len(".json")] == str(record.get("time", ""))[:10], "the record's file name and its time differ")
    except mc.Wrong as e:
        raise Narrow("%s; run parity/model_check.py with a model" % e)
    return "saved live run of %s with %s at %s still matches (no live model asked in this run)" % (
        record["time"][:10], record["model"], record["host"])


RESTIC = "0.20.0"
RESTIC_SHA256 = {"x86_64": ("amd64", "0ccd9fa7885074a24603b051e01bf9bd8b5e45d6a1791e9d9887e9e9372107f7")}    # from the release's SHA256SUMS


def real_restic(b):
    """VORWATCH_TEST_RESTIC, or the official release, held to its checksum and kept in this run's own folder"""
    if os.environ.get("VORWATCH_TEST_RESTIC"):
        with open(os.environ["VORWATCH_TEST_RESTIC"], "rb") as f:
            data = f.read()
    else:
        arch, want = RESTIC_SHA256.get(os.uname().machine, ("", ""))
        if not arch:
            raise Narrow("its own tests pass; no pinned restic for this kind of machine, so the real one was not run")
        url = "https://github.com/restic/restic/releases/download/v%s/restic_%s_linux_%s.bz2" % (RESTIC, RESTIC, arch)
        try:
            with urllib.request.urlopen(url, timeout=60) as resp:
                packed = resp.read(40000000)
        except (OSError, HTTPException) as e:
            raise Narrow("its own tests pass; restic could not be downloaded in this run (%s)" % type(e).__name__)
        need(hashlib.sha256(packed).hexdigest() == want, "the restic download does not match its checksum")
        data = bz2.decompress(packed)
    path = b.put("bin/restic", data)
    os.chmod(path, 0o755)
    return path


def backup_health(b):
    """a real restic repository made here: a good backup is quiet, a wrong password, an exclude and a damaged repository
    are not, a test restore compares and cleans up, and not one byte of the repository changes"""
    restic = real_restic(b)
    for name, text in (("live/etc/a.conf", "one"), ("live/app/x.js", "two"), ("live/app/.env", "K=made-up"), ("live/left/y", "three")):
        b.put(name, text)
    pw = b.put("pw", pick("abcdefghjkmnpqrstuvwxyz", 20) + "\n")
    os.chmod(pw, 0o600)
    own = dict(os.environ, RESTIC_REPOSITORY=b.path("repo"), RESTIC_PASSWORD_FILE=pw)
    sh([restic, "init", "--no-cache"], env=own, ok=(0,))
    sh([restic, "backup", "--no-cache", "--exclude", b.path("live/left"), b.path("live")], env=own, ok=(0,))
    env = {"PATH": b.path("bin") + ":" + os.environ["PATH"], "VORWATCH_BACKUP_CONFIG": b.path("backups.json"), "TMPDIR": b.path("tmp")}
    os.makedirs(b.path("tmp"))

    def look(*paths, **more):
        entry = dict({"name": "nightly", "tool": "restic", "repository": b.path("repo"), "password_file": pw, "paths": [b.path(p) for p in paths]}, **more)
        os.chmod(b.put("backups.json", json.dumps({"backups": [entry]})), 0o600)
        return b.vw("backup", ok=(0, 2), env=env)

    def prints():
        out = {}
        for d, _, names in os.walk(b.path("repo")):
            for n in names:
                with open(os.path.join(d, n), "rb") as f:
                    out[os.path.join(d, n)] = hashlib.sha256(f.read()).hexdigest()
        return out
    before = prints()
    rc, out = look("live/etc", "live/app")
    need(rc == 0 and "\tHIGH\t" not in out and "2 of 2 important path(s) found" in out and "1 file(s) with secret names" in out, "a good restic backup was not read as good")
    need("can delete its own backups" in out, "a repository this server can delete was not reported")
    need("left out of the backup" in look("live/left")[1], "an excluded path was not reported")
    look("live/etc", "live/app")
    out = b.vw("backup", "test-restore", "nightly", env=env)[1]
    need("matches the live file" in out and "Test restore passed" in out, "the test restore did not pass")
    need(not os.listdir(b.path("tmp")), "the test restore left files behind")
    need(prints() == before, "the repository was changed by a check")
    wrong = b.put("wrong", "not-it\n")
    os.chmod(wrong, 0o600)
    rc, out = look("live/etc", password_file=wrong)
    need(rc == 2 and "does not open the repository" in out, "a wrong password was not reported")
    for d, _, names in os.walk(b.path("repo", "data")):
        for n in names:
            os.unlink(os.path.join(d, n))
    look("live/etc")
    need(b.vw("backup", "test-restore", "nightly", ok=(1, 2), env=env)[0] != 0, "a restore from a damaged repository passed")
    return "restic %s, for real: good, excluded, wrong password and damaged cases; the repository was not changed" % RESTIC


def parity_table():
    """docs/PARITY.md, built from ROWS: written grades only, no comparison with other products"""
    lines = ["# Feature parity", "",
             "The best grade each row can get. A run of `parity/scoreboard.py` can lower a grade, never raise it.",
             "green: shipped and tested. basic: works, but narrower. partial: not fully run for real. missing: not built.",
             "", "| Row | Feature | Grade | Still needed |", "|--|--|--|--|"]
    lines += ["| %s | %s | %s | %s |" % r[:4] for r in ROWS]
    return "\n".join(lines) + "\n"


def parity_doc(b):
    try:
        with open(os.path.join(ROOT, "docs", "PARITY.md"), encoding="utf-8") as f:
            text = f.read()
    except OSError:
        raise Failed("docs/PARITY.md is missing")
    need(text == parity_table(), "docs/PARITY.md does not match the rows; run scoreboard.py --write-doc")
    return "docs/PARITY.md matches the rows"


LIVE_KEY = ("Groq", "https://api.groq.com/openai/v1/models")   # what the saved live run of row 22 asked


def key_record(b):
    """no key is sent here: the newest saved live run is read back, and the provider it was run against must still be asked
    the same way. A changed address, or no record, drops the row until the run is repeated."""
    folder = os.path.join(ROOT, "parity", "records")
    names = sorted(n for n in os.listdir(folder) if re.fullmatch(r"key-check-\d{4}-\d\d-\d\d\.json", n)) if os.path.isdir(folder) else []
    if not names:
        raise Narrow("there is no record of a live key check")
    with open(os.path.join(folder, names[-1]), encoding="utf-8") as f:
        record = json.load(f)
    said = {(x.get("provider"), x.get("said")) for x in record.get("live") or []}
    if not {(LIVE_KEY[0], "1 key(s) work"), (LIVE_KEY[0], "1 rejected by the provider")} <= said:
        raise Narrow("the saved live key check does not show a key that passed and one that was rejected")
    kc = helper("vorwatch-keycheck")
    asked = [p for p in kc.PROVIDERS if p[0] == LIVE_KEY[0]]
    if not asked or asked[0][3] != LIVE_KEY[1]:
        raise Narrow("%s is now asked at another address than in the saved live run; run it again" % LIVE_KEY[0])
    return "saved live run of %s with %s still matches the provider's address (no key sent in this run)" % (record.get("date"), LIVE_KEY[0])


# the files whose behaviour a saved live run (parity/records/live-runs.json) speaks for; a change to them, or to a helper
# they load (found by live_files), since the recorded commit means the run no longer shows what the code does today
LIVE_FILES = {"G19": ["bin/vorwatch-attackpath"], "G25": ["bin/vorwatch-web", "bin/vorwatch", "bin/vorwatch-fleetview"], "G21": ["bin/vorwatch-webprobe"],
              "10": ["bin/vorwatch-notify", "bin/vorwatch-notify-chat", "bin/vorwatch-review"],
              "18": ["bin/vorwatch-cloudapi", "bin/vorwatch-cloud"], "23": ["bin/vorwatch-notify-more"],
              "24": ["bin/vorwatch-ticketclose"], "38": ["bin/vorwatch-backup"]}
# words in a row that claim something arrived or was seen by a person: the record must then name what can be looked up
ARRIVAL = re.compile(r"(?i)\b(?:arrived|received|delivered)\b")
# what a live row says until it is run again; dropped from the reason once the saved run matches the code
STALE = "a new live run: the code it speaks for changed after the last one. "
# a helper another bin file loads: load("x"), _load("x"), helper("x"), a SourceFileLoader path, or _p = ...("x")
LOADED = re.compile(r'(?:load|Loader|helper)\w*\(.*?"(vorwatch-[a-z0-9-]+)"|"(vorwatch-[a-z0-9-]+)"\)\s*$|_p\s*=.*"(vorwatch-[a-z0-9-]+)"')
# kinds of evidence a program can look up again; anything else is someone's word
EVIDENCE = ("message-id", "delivery-log", "ticket-url", "call-log")


class Unsupported(Exception):
    """the saved record does not hold up (missing, forged, unknown commit): the row's live claim has nothing under it"""


def live_files(rid):
    """the row's files and every bin helper they load, followed through the helpers"""
    seen, todo = set(), list(LIVE_FILES.get(rid, []))
    while todo:
        rel = todo.pop()
        if rel in seen:
            continue
        seen.add(rel)
        if os.path.basename(rel) == "vorwatch":   # the shell CLI calls every helper; only its own text counts
            continue
        try:
            with open(os.path.join(ROOT, rel), encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            continue
        for line in text.splitlines():
            for m in LOADED.finditer(line):
                name = [g for g in m.groups() if g][0]
                if os.path.isfile(os.path.join(BIN, name)):
                    todo.append("bin/" + name)
    return sorted(seen)


def git_out(*args):
    r = subprocess.run(["git", "-C", ROOT] + list(args), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60)
    return r.returncode, r.stdout.decode(errors="replace")


def evidence_ok(ev):
    """a list of {"kind": one of EVIDENCE, "value": what to look up}; free text is not evidence"""
    return isinstance(ev, list) and bool(ev) and all(
        isinstance(e, dict) and e.get("kind") in EVIDENCE and isinstance(e.get("value"), str) and len(e["value"].strip()) >= 6
        for e in ev)


def live_saved(rid, then=None):
    """a live check for a row that rests on a run written down in parity/records/live-runs.json. The stand-in check (then)
    runs first, every time: what it proves does not depend on the record. The record must be there, give the date the row
    names (not in the future, not before the commit it names), list what was seen and what was not, and name commits
    that are in this branch's history; a record that does not hold up makes the row partial. The files that run spoke
    for, and the helpers they load, must not differ from that commit, committed or not: otherwise the row stays basic
    until the run is repeated and saved again. A claim that something arrived needs evidence that can be looked up."""
    def check(b):
        tried = then(b) if then else ""
        path = os.path.join(ROOT, "parity", "records", "live-runs.json")
        try:
            with open(path, encoding="utf-8") as f:
                rec = json.load(f)["rows"][rid]
            if not isinstance(rec, dict):
                raise TypeError
        except (OSError, ValueError, KeyError, TypeError):
            raise Unsupported("no saved record of the live run in parity/records/live-runs.json")
        note = [r[3] for r in ROWS if r[0] == rid][0]
        date = str(rec.get("date", ""))
        if not re.fullmatch(r"\d{4}-\d\d-\d\d", date) or date + " (parity/records)" not in note:
            raise Unsupported("the saved record's date (%s) is not the one the row names" % date[:20])
        if date > time.strftime("%Y-%m-%d", time.gmtime(time.time() + 86400)):
            raise Unsupported("the saved record's date (%s) is in the future" % date)
        if not (isinstance(rec.get("seen"), list) and rec["seen"] and isinstance(rec.get("limits"), list) and rec["limits"]):
            raise Unsupported("the saved record does not list what was seen and what was not")
        if ARRIVAL.search(note) and not evidence_ok(rec.get("evidence")):
            raise Unsupported("the row says a message arrived, but the record names no evidence that can be looked up "
                              "(a message id, a delivery log line); someone's word is not a check")
        commits = re.findall(r"\b[0-9a-f]{7,40}\b", str(rec.get("code", "")))
        if not commits:
            raise Unsupported("the saved record names no commit")
        if git_out("rev-parse", "--git-dir")[0]:
            raise Narrow("no git history here, so the recorded commit cannot be compared")
        files = live_files(rid)
        for c in commits:
            if git_out("cat-file", "-e", c + "^{commit}")[0]:
                raise Unsupported("the recorded commit %s is not in this repository's history" % c)
            if git_out("merge-base", "--is-ancestor", c, "HEAD")[0]:
                raise Unsupported("the recorded commit %s is not part of this branch's history" % c)
            made = git_out("show", "-s", "--format=%cs", c)[1].strip()
            if re.fullmatch(r"\d{4}-\d\d-\d\d", made) and date < time.strftime(
                    "%Y-%m-%d", time.gmtime(time.mktime(time.strptime(made, "%Y-%m-%d")) - 86400)):
                raise Unsupported("the saved record's date (%s) is before its commit %s was made (%s)" % (date, c, made))
            # against the working tree: an edit not yet committed is code the run did not see either
            rc, out = git_out("diff", "--numstat", c, "--", *files)
            changed = [l.split("\t")[2] for l in out.splitlines() if l.count("\t") >= 2 and l.split("\t")[:2] != ["0", "0"]]
            if rc or changed:
                raise Narrow("%s changed since the live run on %s (%s); run it again" % (", ".join(changed) or "the files", c, date))
        out = "saved live run of %s on %s still matches the code (%d file(s) compared)" % (date, ", ".join(commits), len(files))
        return out + ("; " + tried if tried else "")
    return check


def vscode(b):
    for name in ("test_vscode.js", "test_vscode_run.js"):
        sh(["node", os.path.join(ROOT, "tests", name)], cwd=ROOT, ok=(0,))
    return "extension tests pass; " + marketplace_copy()


LISTING = "vektor-memory.vorwatch-findings"


BOX = r'''
B="$1"; S="$2"
mount -t overlay overlay -o lowerdir=/,upperdir=$B/u,workdir=$B/w $B/m && mount -t proc proc $B/m/proc \
  && mount --rbind /dev $B/m/dev && mount --rbind /run $B/m/run || exit 97
exec chroot $B/m env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root bash -c "$S"
'''
DASHBOARD = r'''
cd /; pins=REPO/bin/vorwatch-engines; cp "$pins" /pins
sed -i -E '/vorwatch-ui-.*tar\.gz/s/"[0-9a-f]{64}"/"'"$(printf '0%.0s' $(seq 64))"'"/' "$pins"
bash REPO/install.sh --defaults --with-dashboard; echo "changed-pin rc=$? installed=$(ls /usr/local/bin | grep -c vorwatch)"
cp /pins "$pins"
bash REPO/install.sh --defaults --with-dashboard; echo "install rc=$?"
bash REPO/install.sh --defaults >/dev/null; echo "again rc=$?"
export VORWATCH_UI_TOKEN=$(od -An -N20 -tx1 /dev/urandom | tr -d ' \n')
/usr/local/bin/vorwatch-ui --demo --port 7913 >/dev/null & app=$!
u=http://127.0.0.1:7913; sleep 2
echo "closed=$(curl -s -o /dev/null -w '%{http_code}' $u/findings)"
echo "login=$(curl -s -c /jar -o /dev/null -w '%{http_code}' -d "token=$VORWATCH_UI_TOKEN" $u/login)"
for p in / /findings /cves; do echo "open $p=$(curl -s -b /jar -o /page -w '%{http_code}' $u$p) $(grep -ci '<h1' /page)"; done
echo "listens=$(python3 -c 'import sys
for f, six in (("/proc/net/tcp", 0), ("/proc/net/tcp6", 1)):
    for l in open(f).read().splitlines()[1:]:
        a, st = l.split()[1], l.split()[3]
        h, p = a.split(":")
        if st == "0A" and int(p, 16) == 7913:
            ip = ".".join(str(int(h[i:i + 2], 16)) for i in (6, 4, 2, 0)) if not six else ("[::1]" if h.endswith("1000000") else "[" + h + "]")
            sys.stdout.write("%s:7913 " % ip)
')"
kill $app; vorwatch uninstall >/dev/null; echo "left=$(ls /usr/local/bin /usr/local/share/vorwatch 2>/dev/null | grep -ci -e vorwatch-ui -e notices)"
'''


def dashboard_install(b):
    """the public pre-release through the real installer, as root in a throwaway copy of this machine's root folder"""
    base = b.path("box")
    for d in "uwm":
        os.makedirs(os.path.join(base, d))
    try:
        # env -i in the box drops the caller's proxy, so a run meant to stay offline would reach GitHub: pass it on
        proxy = "".join("export %s=%s\n" % (k, shlex.quote(os.environ[k])) for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY",
                                                                                  "no_proxy", "NO_PROXY") if os.environ.get(k))
        r = subprocess.run(["sudo", "unshare", "--mount", "--pid", "--fork", "--propagation", "private", "bash", "-c", BOX, "_", base,
                            proxy + DASHBOARD.replace("REPO", ROOT)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600)
    finally:
        subprocess.run(["sudo", "rm", "-rf", base])
    out = r.stdout.decode(errors="replace")
    print(out)
    need(r.returncode != 97, "the throwaway folder could not be mounted")
    if "could not be downloaded" in out and "HTTP Error 404" not in out:
        raise Narrow("the installer step is there; GitHub gave no download in this run")
    for want in ("changed-pin rc=1 installed=0", "does not match the pinned", "install rc=0", "again rc=0", "closed=401", "login=303", "open /=200 1",
                 "open /findings=200 1", "open /cves=200 1", "listens=127.0.0.1:7913 \n", "left=0"):
        need(want in out, "installing the public dashboard: expected %r" % want)
    return "install.sh downloaded the public preview, checked it and installed it; sign-in and pages work on loopback, uninstall removes it, a wrong checksum installs nothing"


def web(url, body=None):
    """a public answer; an outage there is tried three times and then lowers the row, but is no fault of ours"""
    req = urllib.request.Request(url, body, {"Content-Type": "application/json", "Accept": "application/json;api-version=7.2-preview.1"} if body else {})
    for wait in (5, 15, 0):
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                return resp.read(20000000)
        except (OSError, HTTPException) as e:
            why = type(e).__name__ + (" %s" % e.code if isinstance(e, urllib.error.HTTPError) else "")
            time.sleep(wait)
    raise Narrow("the extension's own tests pass; the Visual Studio Marketplace gave no answer in this run (%s)" % why)


def marketplace_copy():
    """the public listing, and its package compared with vscode/ in memory: nothing is saved, installed or run"""
    ask = {"filters": [{"criteria": [{"filterType": 7, "value": LISTING}]}], "flags": 0x1 | 0x2 | 0x80 | 0x100}   # versions and their files
    raw = web("https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery", json.dumps(ask).encode())
    try:
        found = json.loads(raw)["results"][0]["extensions"]
        if not found:
            raise Narrow("the extension's own tests pass; it is not listed in the Visual Studio Marketplace")
        version = found[0]["versions"][0]
        source = next(f["source"] for f in version["files"] if f["assetType"] == "Microsoft.VisualStudio.Services.VSIXPackage")
        if "public" not in found[0]["flags"] or not re.match(r"https://[\w.\-]+\.vsassets\.io/", source):
            raise Narrow("the extension's own tests pass; its Marketplace listing is not public")
        with zipfile.ZipFile(io.BytesIO(web(source))) as z:
            listed = {n[10:].lower(): z.read(n) for n in z.namelist() if n.startswith("extension/")}
    except (ValueError, KeyError, IndexError, TypeError, StopIteration, zipfile.BadZipFile) as e:
        raise Narrow("the extension's own tests pass; the Marketplace answer could not be read (%s)" % type(e).__name__)
    ours = {}
    for name in os.listdir(os.path.join(ROOT, "vscode")):
        with open(os.path.join(ROOT, "vscode", name), "rb") as f:
            ours["license.txt" if name == "LICENSE" else name.lower()] = f.read()      # vsce adds the .txt
    differ = sorted(n for n in set(ours) | set(listed) if ours.get(n) != listed.get(n))
    if differ:
        raise Narrow("the extension's own tests pass; the Marketplace package (%s) is not the one in vscode/: %s" % (version["version"], ", ".join(differ)[:200]))
    return "%s %s is public in the Visual Studio Marketplace and its %d files are the ones in vscode/" % (LISTING, version["version"], len(listed))


# ---------------------------------------------------------------- rows: id, title, best grade, what is still needed, tests, live check

G, B, P, M = "green", "basic", "partial", "missing"


def T(names):
    return ["tests/test_%s.py" % n for n in names.split()]


ROWS = [
    ("G1", "Library advisories (OSV)", G, "", T("trivygap"), library_scan),
    ("G2", "Lockfile readers", G, "", T("trivygap morelocks cheapup lockreaders"), sboms),
    ("G3", "SBOM, CycloneDX and SPDX", G, "", T("trivygap devflow"), sboms),
    ("G4", "VEX import, CycloneDX", G, "", T("devflow"), vex_applied),
    ("G5", "Licence report and gate", G, "", T("policy"), licence_online),
    ("G6", "Malware packages", G, "", T("malware"), None),
    ("G7", "Package install behaviour", G, "", T("behave"), install_behaviour),
    ("G8", "Secrets in files, packed and encoded", G, "", T("packedsecrets secrets2 redact"), packed_secrets),
    ("G9", "Public files and admin addresses", G, "", T("web_real"), public_files),
    ("G10", "Code scan, request to sink", B, "better recall on unseen code", T("taint code jsrecall pyrecall"), None),
    ("G11", "Cross-file flow", G, "nothing; types are read from declarations, constructor calls and return types across the project, not worked out as a compiler does: list and map contents, conflicting or generated types stay unknown, and object types in Rust, Swift and Scala are not resolved", T("xfile typeflow"), None),
    ("G12", "More languages", B, "Kotlin, Rust, Swift and Scala are followed through functions and files, without type inference. Rust paths, redirects and pages are in the extra tier: they were noisy on projects not seen before. First-run recall on small sample apps was 23 of 36 by our own count (Rust, Swift and Scala) and 14 of 18 with no safe twin flagged (Kotlin, follower only; written by someone who had read it, and its four misses have been added since); the other added languages keep pattern rules", T("langrules ktflow blockflow crafted"), more_languages),
    ("G13", "Custom rules", G, "", T("userrules starter_rules"), starter_rules),
    ("G14", "Docker, compose, nginx, systemd", G, "", ["tests/test_iacrules.py", "parity/test_parity.py"], service_files),
    ("G15", "Kubernetes and Terraform", G, "", T("k8sdepth yaml"), cluster_files),
    ("G16", "CloudFormation, ARM, Bicep, Helm", G, "nothing; compared with the real Helm and Bicep on made-up samples. Registry modules and remote templates are counted, parameter files are not read", T("iacgaps helmrender iacresolve tplfull crafted"), template_files),
    ("G17", "CI and git posture", G, "", T("trivy_pains"), workflow_files),
    ("G18", "Checksum and signature checks", G, "", T("medium"), None),
    ("G19", "Attack paths", B, "Run as root on 2026-12-30 (parity/records) on a local WSL2 sandbox with systemd, nginx and Docker, made-up apps only, not an internet server. A container is matched by its mounted or compose folder, root inside a container counts only when that container is privileged or holds the Docker socket or the whole file system and the flawed file is mounted into it (those three cases were tried on a stand-in docker and, on 2027-01-01 at commit eeac671, on a real Docker daemon inside a temporary privileged container), and a secret file only its owner can read gives no path", T("depth attackpath_live r34_hostroot"), live_saved("G19")),
    ("G20", "Personal data exposure", G, "nothing; names, addresses and health words inside running text are not read, only in named columns, keys and dumps; the number types added in 0.17.0 are proven on made-up data only", T("dataclass"), personal_data),
    ("G21", "Passive web checks", B, "Own public sites are opt-in, one GET each. Run for real on 2026-12-30 (parity/records) on two public sites the owner approved: one redirect and one page, with header findings on both; the page content was read and nothing was found in it, so content findings are proven on local servers only", T("web_real webprobe_slow webprobe_own"), live_saved("G21")),
    ("G22", "Merge gate, new findings only", G, "", T("policy"), merge_gate),
    ("G23", "SARIF and GitLab reports", G, "", T("devflow"), report_formats),
    ("G24", "Triage and ignore", G, "", T("devflow falsealarm"), ignore_applied),
    ("G25", "Many servers", G, "Collected over real SSH on 2027-01-01 (parity/records) by a home machine from a temporary container on an internet server, with a key locked to the export command; a fixed finding cleared on the next pull. One remote server, not a full install. With a locked key use `fleet pull`: the live `fleet` page only says that the key allows just the export. A fixed finding stays until the next daily scan or `check --now`", T("next fleetpull r34_fleet"), live_saved("G25")),
    ("G26", "MCP server, read only", G, "", T("mcp"), None),
    ("G27", "Findings probed in web logs", G, "Run by hand on 2026-12-30 on a live internet server: its real nginx logs were read (59,064 requests, no probe of the made-up app), and a probe written into a separate test log was found. Off by default, read only. Rewritten or proxied paths may not match, request bodies are not seen, and a probe is not a breach", T("hits"), None),
    ("1", "Secrets in git history", G, "", T("deepsecrets packedsecrets"), history_secrets),
    ("2", "Secrets in image layers", G, "", T("deepsecrets"), image_secrets),
    ("3", "Reachability", B, "the affected functions: most advisories list none (Ruby, Java and all GHSA records never do), "
     "and reading them from the fix commit is off by default and often finds none (a commit named only by the advisory's CVE or PYSEC record, or only as the fixed point of a GIT range, is read too, and can show a path but not rule one out; only github.com commits and pull requests are read (a pull request's patch from patch-diff.githubusercontent.com)). Measured 2027-01-01 (benchmarks/fixcommits.py, seed 1, 80 advisories each that list no function): a fix commit gave functions for 46 on PyPI and 34 on npm; whether they are the right functions is not measured", T("reach reach_fn callgraph callgraph_more"), reach_calls),
    ("4", "Go programs", G, "", T("image"), go_binary),
    ("5", "Published parity table", G, "", [], parity_doc),
    ("6", "Image package scan", G, "", T("image oci"), images),
    ("7", "Registry pull", G, "", T("pull_sig"), registry_pull),
    ("8", "Docker runtime audit", G, "", T("opsfix"), docker_audit),
    ("9", "Server checks", G, "", T("hostchecks"), server_checks),
    ("10", "Alert delivery", B, "Alert, scheduled-report, ping, syslog and ticket-creation sends now keep a delivery log line (deliveries.jsonl, beside the call ledger): the receiver's message id, or \"accepted\" or \"sent\" when it gives none. One real test email and one real Slack message sent on 2026-12-30 (parity/records) and both arrived, as the owner confirmed. Sent with the helpers: the sends of vorwatch check itself (urgent email and webhook) and the other chat services have run only against local stand-ins, not for real", T("notify_more notify_push next delivery_own") + ["integrations/tests/test_integrations.py"], live_saved("10")),
    ("11", "End of life", G, "", T("watchmore"), end_of_life),
    ("12", "Dashboard and roles", G, "", [], dashboard),
    ("13", "DNS mail records", G, "", T("cloudrules domain"), mail_dns),
    ("14", "Subdomains from certificate records", G, "", [], subdomains),
    ("15", "Pre-commit hook", G, "", T("devflow"), None),
    ("16", "Model explain, scan, review", G, "nothing; one live run is saved: gpt-oss-120b passed 5 of 5 steps on made-up samples. A slower-thinking model (GLM 5.3 Flash) passed 4 of 5: it used up the reply limit", T("aiscan review modelcheck"), model_steps),
    ("17", "VS Code extension", G, "nothing; public in the Visual Studio Marketplace since 2026-12-27. Run in VS Code on Windows only", [], vscode),
    ("18", "Cloudflare posture", B, "Run for real on 2026-12-30 (parity/records) with read requests only (whether the token could also write was not checked)", T("cloudapi"), live_saved("18", cloudflare_stand_in)),
    ("19", "Pull request comments", G, "", T("prcomment"), comment_from_scan),
    ("20", "CI templates", G, "", T("ci_hosts"), None),
    ("21", "Image and file signatures", G, "", T("pull_sig"), signatures),
    ("22", "Live key check", G, "nothing; live with Groq only on 2026-12-27: a real throwaway key passed and a made-up one was rejected (parity/records). The other providers are tested with a mocked network", T("keycheck"), key_record),
    ("23", "Ticket creation", B, "Run live on 2026-12-30 (parity/records) on GitHub Issues, and on Jira Cloud with made-up scan data (Jira Data Center not tried)", T("ticketpath"), live_saved("23", ticket_stand_in)),
    ("24", "Ticket closing", B, "Run live on 2026-12-30 (parity/records) on GitHub Issues, and on Jira Cloud with made-up scan data (Jira Data Center not tried)", T("ticketclose"), live_saved("24")),
    ("25", "Sign-in through a proxy", G, "", [], sso_proxy),
    ("26", "Dashboard install", G, "nothing; `install.sh --with-dashboard` gets a preview for Linux x86_64 or aarch64, a GitHub pre-release since 2026-12-27, pinned by SHA-256 and not signed. The x86_64 file is downloaded, installed and opened in every scoreboard run; the aarch64 program was run when it was built, not downloaded again since. Not in the npm package", T("engines"), dashboard_install),
    ("27", "Runtime detections (Tracee)", G, "", T("tracee"), tracee),
    ("28", "renv, Podfile, cpanfile", B, "an open advisory source that lists pods by name; public pods are matched by repository and version (164 of 171 compared in four public apps, 2026-12-27) and, with `nvd-pods` on, by product name in NVD (seven libraries under their NVD names). libwebp before 1.3.2 (CVE-2023-4863) and AFNetworking 2.5.1 (CVE-2015-3996, NVD only) are reported; NVD matching by name misses products named otherwise and has not been measured on real apps. renv is read from renv.lock only; with no lock file, only exact versions in cpanfile and Podfile are matched, the rest is listed as not checked. On 46 public Podfile.lock files (2027-01-01), 197 of 483 public pods were compared and none matched; 8 false alarms from one Firestore fuzzing record against other Firebase pods were found and fixed; NVD name matching added no hit, so its accuracy is still not measured", T("cpan morelocks cocoapods copied bare_locks"), more_locks),
    ("29", "Your own data-flow records", G, "", T("userflow userflow_langs"), custom_flows),
    ("30", "OpenVEX import", G, "", T("openvex"), openvex_applied),
    ("31", "AWS, Azure, Google Cloud", P, "Azure and Google Cloud have not been read for real. Tried on 2026-12-30 (parity/records): AWS answered every read in one region; no Azure sign-in was present; the Google Cloud project at hand refused all four reads (service switched off or no read role)", T("cloudapi"), None),
    ("32", "Hetzner and DigitalOcean", P, "a Hetzner token that is accepted, and DigitalOcean resources to judge. Tried on 2026-12-30 (parity/records): DigitalOcean answered every read but the account showed no droplet, database or firewall; Hetzner refused the token (HTTP 401)", T("cloudapi"), None),
    ("33", "Independent accuracy", P, "better recall on unseen test sets", [], None),
    ("34", "Active web attack testing", M, "not built by choice", [], None),
    ("35", "Runtime blocking", B, "nginx, Apache 2.4 and Caddy 2 for applying rules, never tried on a production server. On 2027-01-01 log-only, block and undo of one SQL injection route rule passed with made-up requests on real nginx 1.24, Apache 2.4.58 and Caddy 2.6.2 in a temporary container on a server (24 hour wait set to 0, end date not checked). The same day, at commit eeac671, Caddy 2.6.2 in a temporary container also passed log-only, block and undo with uri strip_prefix and with try_files. Earlier: on 2026-12-30 a temporary WSL2 server's nginx 1.24 blocked and released a made-up attack (with the 24 hour wait set to 0). On 2026-12-31 the tests passed against a private nginx 1.24 on WSL2 with made-up requests: log-only, block and undo for a route rule and a User-Agent rule; Cookie and own-header rules blocked before their end date and not after it. Off by default: you put in one rule for one route, first log-only, then blocking, with an end date and undo. A rule looks at one place, the address line (default) or one header; nginx cannot check a request body, so attacks there or elsewhere pass, and a determined attacker can word a request around the patterns. fail2ban, Cloudflare and ModSecurity rules are printed only (Cloudflare and ModSecurity never tried on a server by Vorwatch itself; on 2026-12-31 the printed Apache 2.4 and Caddy 2 rules, edited to block, answered three made-up attacks with 403 and let normal requests through in temporary Docker containers, and as printed only logged them); fail2ban 1.0.2 read and matched them on that temporary server, Cloudflare has not read its rules. No blocking inside the application; on 2027-01-01 (UTC 2026-12-31) a blocking rule on nginx and Apache was still enforced on its last day and no longer on the next, with a faked server clock in a temporary container (the Caddy blocking rule holds an end date too, not tried with a faked clock; the printed log-only Caddy rule has none)", T("block"), None),
    ("36", "Automated penetration agents", M, "not built by choice", [], None),
    ("37", "Automatic fix pull requests", B, "more file kinds and code hosts. Off by default, and opened only by your command after the diff was shown: version bumps in requirements files, package-lock.json, pom.xml, .NET project files, Gradle version catalogs, exact pins in pyproject.toml where no lockfile exists, Gradle build scripts, setup.cfg, packages.config, and yarn 1, pnpm 9, Go, Bundler, Poetry, Cargo, uv, Composer and Pipfile lock files where the new version needs exactly what the old one needed; other lockfiles and your own code are not changed. Bitbucket Cloud, and Cargo, uv, Composer and Pipfile locks: stand-ins only. GitHub or gitlab.com: run for real once, on GitHub, on 2026-12-28 (parity/records) on a throwaway private repository, one pull request for one npm and one Python package; on 2026-12-30 one request each on a throwaway private GitHub repository and a gitlab.com project changed a Gradle catalog, pom.xml, a .NET project file, requirements, pyproject.toml, Gemfile.lock and yarn.lock together; later the same day one more request on each changed package-lock.json, pnpm, Go and Poetry files; public repositories, branch protection, a fine-grained token and a PEP 621 poetry.lock have not been tried; on 2026-12-29 changed yarn, pnpm, Go, Bundler and Poetry files of made-up projects were accepted by the real tools (no pull request); on 2026-12-30/31 one more merge request was opened in a private gitlab.com test project and a second open refused, on a commit before the later private-package-name fix (ticket runs on GitHub and Jira passed earlier on 2026-12-30, rows 23-24; a later attempt, 2026-12-30/31, did not pass); on 2027-01-01 a pull request was opened on a private repository on a throwaway Gitea 1.23.8 and Forgejo 11.0.16 (made-up project, no public server); a second open was refused", T("fixplan fixpr fixpr_more"), None),
    ("38", "Backup health", B, "a run with a real Tarsnap account: none exists, so Tarsnap was tried with stand-in programs only. kopia 0.23.1 was run for real (parity/records). Off by default, reads only. borg 1.2.8 was run for real on 2026-12-30 (parity/records) on local repositories of made-up files; it also read one over SSH from a throwaway server on the same machine. restic is run for real on a local repository; other tools by a folder or marker file, age, size and access only; on 2027-01-01 borg 1.2.8 over SSH and kopia 0.23.1 over SFTP were read from a second container, on a commit the record does not name (the kopia SFTP fix was made during that run); a repository on another machine was not tried; how kopia's config file is read changed after those kopia runs (eeac671) and has not been run with real kopia since", T("backup"), live_saved("38", backup_health)),
    ("39", "Account and SSH key audit", G, "nothing; run on made-up servers. Settings are read from the files, not from the running SSH server; accounts from a directory service are not read", T("accounts"), account_audit),
    ("40", "Unusual sign-ins and log changes", G, "nothing; run on made-up logs. SSH sign-ins only; an account that already signs in from many networks is no longer named for a known key", T("logins"), unusual_logins),
    ("41", "Domain registration and dangling DNS", B, "whether an answering site at a hosting service is yours is told only when you put your proof file on your sites (VORWATCH_SITE_PROOF) or name your hosting account in VORWATCH_HOSTING_OWNER "
     "(both tested on stand-ins only); without either, only the nothing-is-set-up answer of eleven named services is found (GitHub Pages and S3 tried on stand-ins; the others written from their documentation, not checked live); WHOIS end dates are read only in clear forms. Run live on one healthy domain (without WHOIS and HTTP); "
     "the problems were found on stand-in servers only", T("domain"), own_domain),
    ("42", "Scheduled jobs that stopped", G, "nothing; off by default, only the jobs you name. Most cron logs do not say how a job ended, so a marker file is needed for that. Tried on Ubuntu; Fedora and Alpine by made-up logs", T("jobs"), job_watch),
    ("43", "Databases and panels open to the internet", B, "a run on a server with a public address, and firewalld rules tried on a real server (nftables and firewalld rules are now worked out port by port; nftables was compared with real output in containers, firewalld with real connections in containers; jumps to your own chains, named sets, verdict maps and rich rules are now followed; sets whose entries expire or are added by rules, and what is not understood, are listed as not checked). Reads this server only; a firewall in front of it is not seen", T("exposed"), open_databases),
]


SKIPPED = re.compile(r"(?m)^skipped: (?!nothing\s*$)(.+)$|^skip (\S.*)$|^OK \(skipped=(\d+)\)")


def skipped_in(out):
    """what a test file said it left out: a part that did not run is not a pass (a missing tool must not look green)"""
    notes = []
    for m in SKIPPED.finditer(out):
        notes.append(m.group(1) or m.group(2) or "%s test(s)" % m.group(3))
    return "; ".join(n.strip() for n in notes)


SKIPS = {}   # test file: what it said it did not run
# what says "this is a pull request or a side branch": a test's own repositories must not be read that way
CI_NAMES = ("GITHUB_BASE_REF", "GITHUB_EVENT_NAME", "GITHUB_EVENT_PATH", "GITHUB_REF_NAME", "GITHUB_REF_TYPE", "VORWATCH_BASE_BRANCH")


def run_test(path, done={}):
    """same conditions as tests/run_all.sh: nothing may call out, no CI branch names"""
    if path not in done:
        env = {k: v for k, v in os.environ.items() if k not in CI_NAMES and not k.startswith("CI_")}
        for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
            env[k] = "http://127.0.0.1:9"
        env["no_proxy"] = env["NO_PROXY"] = "localhost,127.0.0.1,::1"
        try:
            rc, out = sh([sys.executable, os.path.join(ROOT, path)], env=env, cwd=ROOT, timeout=900)
        except Failed as e:
            rc, out = 1, str(e)
        if rc:
            print("--- %s\n%s" % (path, out[-4000:]))
        done[path] = rc == 0
        SKIPS[path] = skipped_in(out) if rc == 0 else ""
    return done[path]


def check_rows(rows):
    """a row may only be graded green from something that runs: tests, a live check, or both"""
    problems = []
    for rid, title, best, wanted, tests, live in rows:
        if best == G and not tests and not live:
            problems.append("%s is written as green with nothing to run" % rid)
        if best != G and best != M and not wanted:
            problems.append("%s is below green but says nothing about what is still needed" % rid)
    ids = [r[0] for r in rows]
    problems += ["%s is listed twice" % i for i in sorted(set(i for i in ids if ids.count(i) > 1))]
    return problems


USAGE = "usage: python3 parity/scoreboard.py [--only ID,ID | --write-doc | --help]"


def main():
    args = sys.argv[1:]
    if args in (["--help"], ["-h"]):
        print(USAGE + "\n\n" + __doc__.split("\n\n", 1)[1].rstrip())
        return 0
    # anything not listed stops here: a full run starts containers and uses sudo
    if not (args in ([], ["--write-doc"]) or (len(args) == 2 and args[0] == "--only" and not args[1].startswith("-"))):
        print("unknown arguments: %s\n%s" % (" ".join(args), USAGE), file=sys.stderr)
        return 2
    if args == ["--write-doc"]:
        with open(os.path.join(ROOT, "docs", "PARITY.md"), "w", encoding="utf-8", newline="\n") as f:
            f.write(parity_table())
        return 0
    only = sys.argv[2].split(",") if sys.argv[1:2] == ["--only"] else None
    problems = check_rows(ROWS) + ["--only names no row: %s" % i for i in only or [] if i not in [r[0] for r in ROWS]]
    if problems:
        print("\n".join(problems))
        return 1
    for name in os.listdir(BIN):
        os.chmod(os.path.join(BIN, name), 0o755)
    os.chmod(os.path.join(ROOT, "tests", "fake_cli.py"), 0o755)
    results, broken = [], False
    for rid, title, best, wanted, tests, live in ROWS:
        if only and rid not in only:
            continue
        grade, why, start = best, wanted, time.time()
        bad = [t for t in tests if not run_test(t)]
        left = ["%s skipped %s" % (t, SKIPS[t]) for t in tests if SKIPS.get(t)]
        if bad:
            broken = True
            grade, why = P, "test failed: " + ", ".join(bad)
        elif left:
            grade, why = P, "not run here: " + ", ".join(left)
        elif live:
            try:
                note = live(Box())
                if note.startswith("saved live run of ") and wanted.startswith(STALE):
                    wanted = wanted[len(STALE):]
                why = wanted + ("; " if wanted else "") + note
            except Unsupported as e:
                grade, why = (P if best != M else M), "the live claim has no record under it: " + str(e)
            except Narrow as e:
                grade, why = (B if best in (G, B) else best), str(e)
            except Exception as e:   # anything unexpected is a row that did not pass, never a pass
                broken = True
                grade = P if best != M else M
                why = "live check failed: %s" % (e if isinstance(e, Failed) else type(e).__name__)
        elif grade == G:
            why = "tests run here"
        results.append((rid, title, grade, why))
        print("%-4s %-8s %s - %s (%ds)" % (rid, grade, title, why, time.time() - start), flush=True)
    count = {g: sum(1 for r in results if r[2] == g) for g in (G, B, P, M)}
    lines = ["## Parity scoreboard", "",
             "| Rows | Green | Basic | Partial | Missing |", "|--|--|--|--|--|",
             "| %d | %d | %d | %d | %d |" % (len(results), count[G], count[B], count[P], count[M]), "",
             "| Row | Feature | Grade | Reason or need |", "|--|--|--|--|"]
    lines += ["| %s | %s | %s | %s |" % (r[0], r[1], r[2], r[3].replace("|", "/")) for r in results]
    text = "\n".join(lines) + "\n"
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(text)
    print(text)
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main())
