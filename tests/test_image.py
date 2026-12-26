"""Image scan accuracy on fixtures built here: RPM databases, zstd layers, language packages, fixes, Dockerfile links.

The RPM, BuildKit and Go layouts are written from their formats, not taken from real images."""
import contextlib
import gzip
import hashlib
import http.server
import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import sqlite3
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import zipfile

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "..", "bin")
TOOL = os.path.join(BIN, "vorwatch-imagescan")
TMP = tempfile.mkdtemp(prefix="vwimage-")
ENV = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", VORWATCH_CLOUD_CONF=os.path.join(TMP, "cloud.conf"),
           VORWATCH_CLOUD_LEDGER=os.path.join(TMP, "ledger.jsonl"), VORWATCH_LIB_CACHE=os.path.join(TMP, "cache.json"))
for k in ("VORWATCH_OFFLINE", "VORWATCH_OSV_BASE", "VORWATCH_ZSTD"):
    ENV.pop(k, None)
failed, skipped = [], []

loader = importlib.machinery.SourceFileLoader("imagescan", TOOL)
scan = importlib.util.module_from_spec(importlib.util.spec_from_loader("imagescan", loader))
loader.exec_module(scan)


def check(name, ok, detail=""):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)
        print("      " + str(detail)[:900])


def run(*args, **env):
    r = subprocess.run([sys.executable, TOOL] + list(args), capture_output=True, text=True,
                       env=dict(ENV, **env), timeout=120)
    return r.stdout + r.stderr


def path(*p):
    return os.path.join(TMP, *p)


def write(name, data):
    with open(path(name), "wb") as f:
        f.write(data.encode() if isinstance(data, str) else data)
    return path(name)


def tar(files):
    """[(name, data[, mode])]"""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, data, *mode in files:
            data = data.encode() if isinstance(data, str) else data
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = mode[0] if mode else 0o644
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def image(name, layers, history=None):
    names = ["blobs/sha256/l%d" % i for i in range(len(layers))]
    manifest = [{"RepoTags": ["demo:1"], "Layers": names, "Config": "config.json"}]
    return write(name, tar(list(zip(names, layers)) + [("manifest.json", json.dumps(manifest)),
                                                       ("config.json", json.dumps({"history": history or []}))]))


def listed(out):
    return {tuple(l.split("\t")[1:4]) for l in out.splitlines() if l.startswith("PKG\t")}


# ---------------------------------------------------------------- RPM database builders
def header(name, version, release, epoch=None, source=None):
    entries, store = [], b""
    for tag, value in ((1000, name), (1001, version), (1002, release), (1044, source), (1003, epoch)):
        if value is None:
            continue
        if isinstance(value, int):
            store += b"\0" * (-len(store) % 4)
            entries.append((tag, 4, len(store), 1))
            store += struct.pack(">I", value)
        else:
            entries.append((tag, 6, len(store), 1))
            store += value.encode() + b"\0"
    return struct.pack(">II", len(entries), len(store)) + b"".join(struct.pack(">IIII", *e) for e in entries) + store


def sqlite_db(blobs, wal=False):
    name = path("db%d.sqlite" % len(os.listdir(TMP)))
    db = sqlite3.connect(name)
    if wal:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA wal_autocheckpoint=0")
    db.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL)")
    db.executemany("INSERT INTO Packages (blob) VALUES (?)", [(b,) for b in blobs])
    db.commit()
    out = []
    for suffix in ("", "-wal") if wal else ("",):
        with open(name + suffix, "rb") as f:
            out.append(f.read())
    db.close()
    return out


def ndb(blobs):
    slots, body = b"", b""
    for i, blob in enumerate(blobs, 1):
        block = (4096 + len(body)) // 16
        record = struct.pack("<4sIII", b"BlbS", i, 1, len(blob)) + blob
        record += b"\0" * (-len(record) % 16)
        slots += struct.pack("<4sIII", b"Slot", i, block, len(record) // 16)
        body += record
    head = struct.pack("<4sIII", b"RpmP", 0, 1, 1).ljust(32, b"\0")
    slots += struct.pack("<4sIII", b"Slot", 0, 0, 0) * ((4096 - 32 - len(slots)) // 16)
    return head + slots + body


def bdb(blobs, end="<", size=512):
    def page(number, kind, entries=0, offset=0, following=0, body=b""):
        return (struct.pack(end + "8xIIIHHBB", number, 0, following, entries, offset, 0, kind) + body).ljust(size, b"\0")

    overflow, records, number = [], [], 2
    for i, blob in enumerate(blobs):
        records.append((struct.pack(end + "BI", 1, i), struct.pack(end + "B3xII", 3, number, len(blob))))
        for at in range(0, len(blob), size - 26):
            part = blob[at:at + size - 26]
            last = at + size - 26 >= len(blob)
            overflow.append(page(number, 7, 1, len(part) if last else 0, 0 if last else number + 1, part))
            number += 1
    index, data = [], b""
    top = size
    for key, value in records:
        for item in (key, value):
            top -= len(item)
            index.append(top)
            data = item + data
    table = struct.pack(end + "%dH" % len(index), *index)
    hash_page = (struct.pack(end + "8xIIIHHBB", 1, 0, 0, len(index), top, 0, 13) + table).ljust(top, b"\0") + data
    meta = struct.pack(end + "8xIIII8xI", 0, 0x061561, 9, size, number - 1).ljust(size, b"\0")
    return meta + hash_page + b"".join(overflow)


RPMS = [header("openssl-libs", "3.0.7", "24.el9", 1, "openssl-3.0.7-24.el9.src.rpm"),
        header("bash", "5.1.8", "9.el9", None, "bash-5.1.8-9.el9.src.rpm"),
        header("big", "1.0", "1", None, "big-" + "x" * 1500 + "-1.0-1.src.rpm"),
        header("gpg-pubkey", "abc", "1")]
ROCKY = ("etc/os-release", 'ID="rocky"\nVERSION_ID="9.3"\n')
TRUTH = {("Rocky Linux:9", "openssl-libs", "1:3.0.7-24.el9"), ("Rocky Linux:9", "bash", "5.1.8-9.el9"),
         ("Rocky Linux:9", "big", "1.0-1")}

wal = sqlite_db(RPMS, wal=True)
for label, files in (
        ("sqlite", [("var/lib/rpm/rpmdb.sqlite", sqlite_db(RPMS)[0])]),
        ("sqlite with its WAL", [("usr/lib/sysimage/rpm/rpmdb.sqlite", wal[0]), ("usr/lib/sysimage/rpm/rpmdb.sqlite-wal", wal[1])]),
        ("ndb", [("usr/lib/sysimage/rpm/Packages.db", ndb(RPMS))]),
        ("Berkeley DB", [("var/lib/rpm/Packages", bdb(RPMS))]),
        ("Berkeley DB big-endian", [("var/lib/rpm/Packages", bdb(RPMS, ">"))])):
    out = run(image("rpm.tar", [tar([ROCKY] + files)]), "--list")
    check("RPM %s: exactly the packages put in" % label, listed(out) == TRUTH and "ERR" not in out, out)
for label, name, data in (("ndb", "Packages.db", ndb(RPMS)[:4200]), ("Berkeley DB", "Packages", bdb(RPMS)[:1100]),
                          ("sqlite", "rpmdb.sqlite", b"junk" * 100)):
    out = run(image("bad.tar", [tar([ROCKY, ("var/lib/rpm/" + name, data)])]), "--list")
    check("damaged RPM %s is reported" % label, "ERR\tRPM" in out, out)

# ---------------------------------------------------------------- zstd
plain = tar([("etc/os-release", "ID=debian\nVERSION_ID=12\n"),
             ("var/lib/dpkg/status", "Package: zlib\nStatus: install ok installed\nVersion: 1\n")])
try:
    import zstandard
    packed = zstandard.ZstdCompressor().compress(plain)
    body = ("import sys, zstandard\n"
            "with open(sys.argv[-1], 'rb') as f:\n"
            "    zstandard.ZstdDecompressor().copy_stream(f, sys.stdout.buffer)\n")
except ImportError:   # stands in for the tool: same magic, another compressor behind it
    packed = b"\x28\xb5\x2f\xfd" + gzip.compress(plain)
    body = "import gzip, sys\nsys.stdout.buffer.write(gzip.decompress(open(sys.argv[-1], 'rb').read()[4:]))\n"
system = shutil.which("zstd")
if system:
    fake = system
    packed = subprocess.run([system, "-q", "-c"], input=plain, capture_output=True, check=True).stdout
elif os.name == "nt":
    script = write("zstd.py", body)
    fake = write("zstd.cmd", '@"%s" "%s" %%*\r\n' % (sys.executable, script))
else:
    fake = write("zstd", "#!%s\n%s" % (sys.executable, body))
    os.chmod(fake, 0o755)
img = image("zstd.tar", [packed])
out = run(img, "--list", VORWATCH_ZSTD=fake)
check("zstd layer read through the tool", listed(out) == {("Debian:12", "zlib", "1")} and "ERR" not in out, out)
out = run(img, "--list", VORWATCH_ZSTD=path("no-such-zstd"))
check("zstd without the tool is 'not checked'", "no zstd tool" in out and not listed(out), out)
out = run(image("zbad.tar", [packed[:len(packed) // 2]]), "--list", VORWATCH_ZSTD=fake)
check("a cut zstd layer is an error", "did not finish" in out, out)


# ---------------------------------------------------------------- language packages
def jar(*poms, nested=()):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for group, artifact, version in poms:
            z.writestr("META-INF/maven/%s/%s/pom.properties" % (group, artifact),
                       "#x\r\ngroupId=%s\r\nartifactId=%s\r\nversion=%s\r\n" % (group, artifact, version))
        for i, data in enumerate(nested):
            z.writestr("BOOT-INF/lib/n%d.jar" % i, data)
    return buf.getvalue()


def uv(n):
    out = b""
    while n >= 0x80:
        out += bytes([n & 0x7f | 0x80])
        n >>= 7
    return out + bytes([n])


def gobinary(pad):
    modules = (b"S" * 16 + b"path\tex/app\nmod\tex/app\t(devel)\t\ndep\tgithub.com/a/b\tv1.2.3\th1:x\n"
               b"dep\tgithub.com/old/c\tv0.1.0\th1:x\n=>\tgithub.com/new/c\tv0.2.0\th1:y\n" + b"E" * 16)
    info = b"\xff Go buildinf:" + bytes([8, 2]) + b"\0" * 16 + uv(8) + b"go1.21.4" + uv(len(modules)) + modules
    return b"\x7fELF" + b"\0" * pad + info + b"\0" * 64


app = [("usr/share/app/app.jar", jar(("org.ex", "app", "1.0"), nested=[jar(("org.apache.logging", "log4j-core", "2.14.1"))])),
       ("usr/local/bin/server", gobinary(3 * 1024 * 1024 - 7), 0o755),     # the marker crosses a read boundary
       ("usr/local/bin/tool", gobinary(100), 0o755),
       ("usr/lib/ruby/gems/3.1.0/specifications/nokogiri-1.13.0-x86_64-linux.gemspec", "x"),
       ("usr/lib/ruby/gems/3.1.0/specifications/default/rake-13.0.6.gemspec", "x"),
       ("var/www/vendor/composer/installed.json", json.dumps({"packages": [{"name": "monolog/monolog", "version": "v2.0.0"}]})),
       ("app/App.deps.json", json.dumps({"libraries": {"Newtonsoft.Json/12.0.1": {"type": "package"},
                                                       "App/1.0.0": {"type": "project"}}})),
       ("usr/lib/python2.7/site-packages/six-1.10.0.egg-info/PKG-INFO", "Name: six\nVersion: 1.10.0\n"),
       ("opt/node_modules/@s/p/package.json", '{"name":"@s/p","version":"2.0.0"}'),
       ("opt/go-source/notes.txt", gobinary(100))]                          # not executable: not a program
LANG = {("Maven", "org.ex:app", "1.0"), ("Maven", "org.apache.logging:log4j-core", "2.14.1"), ("Go", "stdlib", "1.21.4"),
        ("Go", "github.com/a/b", "1.2.3"), ("Go", "github.com/new/c", "0.2.0"), ("RubyGems", "nokogiri", "1.13.0"),
        ("RubyGems", "rake", "13.0.6"), ("Packagist", "monolog/monolog", "2.0.0"), ("NuGet", "Newtonsoft.Json", "12.0.1"),
        ("PyPI", "six", "1.10.0"), ("npm", "@s/p", "2.0.0")}
out = run(image("lang.tar", [tar(app)]), "--list")
got = listed(out)
check("language packages: nothing missed, nothing extra", got == LANG and "ERR" not in out,
      (sorted(LANG - got), sorted(got - LANG), out))
out = run(image("gone.tar", [tar(app), tar([("usr/local/bin/server", "#!/bin/sh\n", 0o755), ("usr/local/bin/.wh.tool", ""),
                                              ("usr/share/.wh..wh..opq", "")])]), "--list")
check("replaced or removed programs and JARs are not reported",
      listed(out) == {k for k in LANG if k[0] not in ("Go", "Maven")}, out)
out = run(image("nopom.tar", [tar([("a.jar", jar()), ("b.jar", "not a zip")])]), "--list")
check("JARs that cannot be named or read are reported", "no Maven coordinates" in out and "b.jar could not be read" in out, out)

# ---------------------------------------------------------------- versions and fixes
ORDER = {  # each list is in rising order
    "Debian:12": ["1.0~rc1", "1.0", "1.0+deb12u1", "1.0+deb12u2", "1.0.1", "1.2-1", "1.2-1+b1", "1.10", "1:0.1"],
    "Alpine:v3.19": ["1.2_alpha1", "1.2_rc1", "1.2", "1.2-r1", "1.2_p1", "1.2a", "1.2.1", "1.10"],
    "Rocky Linux:9": ["1.0~rc1-1", "1.0-1", "1.0-2.el9", "1.0^git1-1", "1.0.1-1", "1.10-1", "1:0.5-1"],
    "npm": ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-beta", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.10.0"],
    "PyPI": ["1.0.dev1", "1.0a1", "1.0rc1", "1.0", "1.0.post1", "1.1"],
    "Maven": ["2.0-beta9", "2.0-rc1", "2.0", "2.14.1", "2.15.0"],
}
wrong = [(eco, a, b) for eco, vs in ORDER.items() for i, a in enumerate(vs) for j, b in enumerate(vs)
         if scan.compare(eco, a, b) != (i > j) - (i < j)]
check("version order in %d pairs" % sum(len(v) ** 2 for v in ORDER.values()), not wrong, wrong[:8])


def affected(eco, name, *ranges):
    return {"package": {"ecosystem": eco, "name": name},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": a}] + ([{"fixed": b}] if b else [])}
                       for a, b in ranges]}


def fixes(version, *entries, eco="npm", name="x"):
    return scan.fixed_for({"affected": list(entries)}, eco, name, version)


two = affected("npm", "x", ("0", "1.2.6"), ("2.0.0", "2.4.0"))
check("the fix of the branch in use, not another", fixes("2.1.0", two) == ("2.4.0", "2.4.0") and fixes("1.0.0", two)[1] == "1.2.6")
check("another release's fix is not offered",
      fixes("1.0-1", affected("Debian:11", "x", ("0", "1.0-2")), affected("Debian:12", "x", ("0", "1.1-1")), eco="Debian:12")[1] == "1.1-1")
check("no fix is said plainly", fixes("1.0.0", affected("npm", "x", ("0", None))) == ("no fix listed", None))


# ---------------------------------------------------------------- findings, advice and Dockerfile links
VULNS = {"A": affected("Debian:12", "openssl", ("0", "3.0.2-1")), "B": affected("Debian:12", "openssl", ("0", "3.0.9-1")),
         "C": affected("Debian:12", "openssl", ("0", None)), "D": affected("npm", "lodash", ("0", "4.17.21")),
         "E": affected("Rocky Linux:9", "openssl", ("0", "1:3.0.7-25.el9"))}
asked = []


class OSV(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def answer(self, value):
        data = json.dumps(value).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/query":
            return self.answer({"vulns": [{"id": "X"}]})
        asked.extend((q["package"]["ecosystem"], q["package"]["name"]) for q in body["queries"])
        self.answer({"results": [{"vulns": [
            {"id": i} for i, a in VULNS.items()
            if a["package"] == {"ecosystem": q["package"]["ecosystem"], "name": q["package"]["name"]}]}
            for q in body["queries"]]})

    def do_GET(self):
        vid = self.path.rsplit("/", 1)[1]
        self.answer({"id": vid, "affected": [VULNS[vid]], "database_specific": {"severity": "high"}})


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), OSV)
threading.Thread(target=server.serve_forever, daemon=True).start()
NET = dict(VORWATCH_OSV_BASE="http://127.0.0.1:%d" % server.server_address[1], NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")

status = "Package: openssl\nStatus: install ok installed\nVersion: 3.0.1-1\n\n"
layers = [tar([("etc/os-release", "ID=debian\nVERSION_ID=12\n"), ("var/lib/dpkg/status", status)]),
          tar([("var/lib/dpkg/status", status + "Package: curl\nStatus: install ok installed\nVersion: 8.0\n")]),
          tar([("app/package-lock.json", json.dumps({"packages": {"node_modules/lodash": {"version": "4.17.15"}}}))])]
modern = [{"created_by": "/bin/sh -c #(nop) ADD file:abc in / "},
          {"created_by": 'CMD ["bash"]', "empty_layer": True},
          {"created_by": "RUN |1 V=1 /bin/sh -c apt-get update && apt-get install -y curl # buildkit"},
          {"created_by": "WORKDIR /app", "empty_layer": True},
          {"created_by": "COPY package-lock.json /app/ # buildkit"}]
classic = [modern[0], modern[1], {"created_by": "/bin/sh -c apt-get update && apt-get install -y curl"},
           {"created_by": "/bin/sh -c #(nop) WORKDIR /app", "empty_layer": True},
           {"created_by": "/bin/sh -c #(nop) COPY file:123 in /app/ "}]
docker = write("Dockerfile", "FROM node:20 AS build\nRUN make\n\nFROM debian:12\n# tools\nRUN apt-get update && \\\n"
                             "    apt-get install -y curl\nWORKDIR /app\nCOPY package-lock.json /app/\n")
for label, history in (("BuildKit", modern), ("classic builder", classic)):
    out = run(image("df.tar", layers, history), "--dockerfile", docker, **NET)
    check("%s history links each finding to its source" % label,
          "LINK\tDebian:12\topenssl\t3.0.1-1\tbase image debian:12 (Dockerfile:4)" in out
          and "LINK\tnpm\tlodash\t4.17.15\tDockerfile:9 COPY" in out and "ERR" not in out, out)
check("advice is the version that clears every fixable advisory",
      "ADVICE\tDebian:12\topenssl\t3.0.1-1\t3.0.9-1\tupgrade to this or later: covers 2 of 3 advisories; 1 have no" in out
      and "ADVICE\tnpm\tlodash\t4.17.15\t4.17.21" in out, out)
out = run(image("df.tar", layers, modern), "--list", "--dockerfile", docker)
check("a package added by a RUN line is linked to it", "LINK\tDebian:12\tcurl\t8.0\tDockerfile:6 RUN" in out, out)
other = write("Other", "FROM alpine\nRUN apk add git\n")
out = run(image("df.tar", layers, modern), "--list", "--dockerfile", other)
check("an unrelated Dockerfile is not linked", "LINK" not in out and "does not match" in out, out)
asked.clear()
out = run(image("rocky.tar", [tar([ROCKY, ("var/lib/rpm/rpmdb.sqlite", sqlite_db(RPMS)[0])])]), **NET)
check("RPM findings asked by binary and source name",
      ("Rocky Linux:9", "openssl") in asked and "FIND\tRocky Linux:9\topenssl-libs\t1:3.0.7-24.el9\tE\tHIGH\t1:3.0.7-25.el9" in out, out)
server.shutdown()

# ---------------------------------------------------------------- RPM version order, as rpm itself orders
VECTORS = [("1.0", "1.0", 0), ("1.0", "2.0", -1), ("2.0.1", "2.0", 1), ("5.5p1", "5.5p10", -1), ("10xyz", "10.1xyz", -1),
           ("xyz10", "xyz10.1", -1), ("2a", "2.0", -1), ("1.0", "1.0a", -1), ("6.0.rc1", "6.0", 1), ("10b2", "10a1", 1),
           ("1.001", "1.1", 0), ("4_0", "4.0", 0), ("1.0~rc1", "1.0", -1), ("1.0~rc1", "1.0~rc2", -1),
           ("1.0~rc1~git123", "1.0~rc1", -1), ("1.0^", "1.0", 1), ("1.0^git1", "1.0", 1), ("1.0^git1", "1.01", -1),
           ("1.0^20160101", "1.0.1", -1), ("1.0^20160101^git1", "1.0^20160101", 1), ("1.0~rc1^git1", "1.0~rc1", 1),
           ("1.0^git1~pre", "1.0^git1", -1)]
wrong = [(a, b, w) for a, b, w in VECTORS if scan.rpm_part(a, b) != w or scan.rpm_part(b, a) != -w]
check("rpm version order: tilde, caret, letters and numbers", not wrong, wrong)
check("rpm epoch wins over version", scan.compare("Fedora:43", "1:0.1-1", "9.9-1") == 1
      and scan.compare("Amazon Linux:2023", "0:2.0-1.amzn2023", "2.0-1.amzn2023") == 0
      and scan.compare("SUSE:Linux Micro 6.0", "1.0~rc1-1.1", "1.0-1.1") == -1)

# ---------------------------------------------------------------- distributions
def rel(ident, version):
    return scan.release({"etc/os-release": ('ID="%s"\nVERSION_ID="%s"\n' % (ident, version)).encode()})


check("SUSE, Fedora and Amazon Linux releases are named",
      [rel("sles", "15.6"), rel("sles", "16.0"), rel("opensuse-tumbleweed", "20261201"), rel("fedora", "43"),
       rel("amzn", "2023"), rel("centos", "9")] == ["SUSE:Linux Enterprise Server 15 SP6", "SUSE:Linux Enterprise Server 16.0",
      "openSUSE:Tumbleweed", "Fedora:43", "Amazon Linux:2023", ""])
ecos = {e for e, _n in scan.asked_as(("SUSE:Linux Enterprise Server 15 SP6", "curl", "1"), "")}
check("SLES is asked for by module and LTSS too", "SUSE:Linux Enterprise Module for Basesystem 15 SP6" in ecos
      and "SUSE:Linux Enterprise Server 15 SP6-LTSS" in ecos)
out = run(image("centos.tar", [tar([("etc/os-release", 'ID="centos"\nVERSION_ID="9"\n'),
                                    ("var/lib/rpm/rpmdb.sqlite", sqlite_db(RPMS)[0])])]))
check("CentOS is 'not checked' with its reason", "CentOS publishes no security advisory data" in out and "FIND" not in out, out)

# ---------------------------------------------------------------- repository advisory lists (format of updateinfo.xml)
UPDATES = b"""<?xml version="1.0"?><updates>
<update type="security"><id>FEDORA-2026-aaa</id><title>openssl</title><severity>Important</severity>
<description>Fixes CVE-2026-1111</description><pkglist><collection>
<package name="openssl-libs" version="3.0.7" release="25.fc43" epoch="1" arch="x86_64"/>
<package name="openssl" version="3.0.7" release="25.fc43" epoch="1" arch="src"/>
<package name="bash" version="5.1.8" release="9.el9" epoch="0" arch="x86_64"/></collection></pkglist></update>
<update type="bugfix"><id>FEDORA-2026-bbb</id><pkglist><collection>
<package name="big" version="9" release="1" epoch="0" arch="noarch"/></collection></pkglist></update></updates>"""
packed = gzip.compress(UPDATES)
index = ('<repomd xmlns="http://linux.duke.edu/metadata/repo"><data type="updateinfo"><checksum type="sha256">%s</checksum>'
         '<location href="repodata/updateinfo.xml.gz"/></data></repomd>' % hashlib.sha256(packed).hexdigest()).encode()


def repo(url, sent, body=packed):
    return index if url.endswith("repomd.xml") else body if url.endswith(".gz") else \
        b"https://cdn.amazonlinux.com/al2023/core/guids/x/x86_64/\n"


def looked(eco, get):
    buf, notes = io.StringIO(), set()
    key = (eco, "openssl-libs", "1:3.0.7-24.fc43")
    found = {key: ("db", ""), (eco, "bash", "5.1.8-9.el9"): ("db", ""), (eco, "big", "1.0-1"): ("db", "")}
    with contextlib.redirect_stdout(buf):
        scan.repo_lookup(found, sorted(found), notes, {}, get)
    return buf.getvalue(), " ".join(notes)


for eco in ("Fedora:43", "Amazon Linux:2023"):
    out, notes = looked(eco, repo)
    check("%s: only the security fix that is newer is found" % eco, out.count("FIND\t") == 1 and not notes
          and "openssl-libs\t1:3.0.7-24.fc43\tFEDORA-2026-aaa\tHIGH\t1:3.0.7-25.fc43\tdb\tCVE-2026-1111" in out, out + notes)
out, notes = looked("Fedora:43", lambda u, s: repo(u, s, gzip.compress(b"<updates/>")))
check("a changed advisory list is 'not checked'", "checksum" in notes and "were not checked" in notes and not out, notes)
out = run(image("fed.tar", [tar([("etc/os-release", "ID=fedora\nVERSION_ID=43\n"),
                                 ("var/lib/rpm/rpmdb.sqlite", sqlite_db(RPMS)[0])])]))
check("repository advisories are off by default: said, nothing recorded",
      "rpm-advisories is off" in out and "FIND" not in out and (not os.path.exists(ENV["VORWATCH_CLOUD_LEDGER"])
      or "rpm-advisories" not in open(ENV["VORWATCH_CLOUD_LEDGER"]).read()), out)

# ---------------------------------------------------------------- the live host: dnf and zypper, cache only
lib = scan.libscan


def host(info, replies, days=1):
    calls = []

    def fake(argv):
        calls.append(" ".join(argv))
        for key, reply in replies:
            if key in calls[-1]:
                return reply
        return 0, "", ""
    return "\n".join(lib.system_scan(info, fake, lambda t: t in ("dnf", "zypper"), lambda: days)), calls


DNF = "FEDORA-2026-aaa Important/Sec. curl-8.1-1.fc43.x86_64\n"
out, calls = host({"ID": "fedora", "VERSION_ID": "43"}, [
    ("--with-cve", (0, "CVE-2026-2222 Important/Sec. curl-8.1-1.fc43.x86_64\n", "")),
    ("--security", (0, DNF, "")), ("rpm -qa", (0, "curl\t8.0-1.fc43\n", ""))])
check("dnf findings, cache only", "FIND\tfedora 43\tcurl\t8.0-1.fc43\tFEDORA-2026-aaa\tHIGH\t8.1-1.fc43\tdnf\tCVE-2026-2222" in out
      and "ERR" not in out and all(" -C " in c for c in calls if c.startswith("dnf")), out)
out, _ = host({"ID": "amzn", "VERSION_ID": "2023"}, [])
check("an empty dnf cache is 'not checked'", "NOT checked" in out and "STAT" not in out, out)
out, _ = host({"ID": "fedora"}, [("--all", (0, DNF, ""))], days=30)
check("an old cache is said", "STAT" in out and "30 days old" in out and "FIND" not in out, out)
PATCHES = "Repository | Name | Category | Severity | Interactive | Status | Summary\n---+---+---+---+---+---+---\n" \
          "repo | SUSE-2026-1 | security | important | --- | needed | curl\n"
out, calls = host({"ID": "sles", "VERSION_ID": "15.6"}, [("patches", (0, PATCHES, ""))])
check("zypper findings, no refresh", "SUSE-2026-1\tHIGH" in out and all("--no-refresh" in c for c in calls), out)
out, _ = host({"ID": "opensuse-tumbleweed"}, [])
check("a system without patch data is 'not checked'", "NOT checked" in out and "STAT" not in out, out)
out, _ = host({"ID": "sles"}, [("patches", (106, "", "repository skipped"))])
check("a failing package manager is 'not checked'", "NOT checked" in out, out)
for info in ({"ID": "centos", "VERSION_ID": "9"}, {"ID": "gentoo"}, {}):
    out, calls = host(info, [])
    check("%s is 'not checked'" % (info.get("ID") or "an unknown system"), out.startswith("ERR") and "NOT checked" in out and not calls, out)

shutil.rmtree(TMP, ignore_errors=True)
print("skipped: %s" % (", ".join(skipped) or "nothing"))
print("FAILED: %d" % len(failed))
sys.exit(1 if failed else 0)
