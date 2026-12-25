"""Cloud posture (fake CLI), image scan (made-up image, local fake OSV), verification (local tools), fleet view."""
import base64
import gzip
import hashlib
import http.server
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "..", "bin")
TMP = tempfile.mkdtemp(prefix="vwnext-")
ENV = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", VORWATCH_CLOUD_CONF=os.path.join(TMP, "cloud.conf"),
           VORWATCH_CLOUD_LEDGER=os.path.join(TMP, "ledger.jsonl"), FAKE_LOG=os.path.join(TMP, "cli.log"),
           VORWATCH_LIB_CACHE=os.path.join(TMP, "cache.json"))
for k in ("VORWATCH_OFFLINE", "VORWATCH_FLEET_KEY_FILE", "VORWATCH_OSV_BASE"):
    ENV.pop(k, None)
failed, skipped = [], []


def check(name, ok, detail=""):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)
        print("      " + str(detail)[:700])


def run(tool, *args, **env):
    r = subprocess.run([sys.executable, os.path.join(BIN, tool)] + list(args), capture_output=True, text=True,
                       env=dict(ENV, **env), timeout=120)
    return r.returncode, r.stdout + r.stderr


def path(*p):
    return os.path.join(TMP, *p)


def write(p, data):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(data.encode() if isinstance(data, str) else data)
    return p


# ---------------------------------------------------------------- cloud
if os.name == "nt":  # Windows runs the fake .py CLI only when PATHEXT lists it
    os.environ["PATHEXT"] = os.environ.get("PATHEXT", ".EXE") + ";.PY"
fake = os.path.join(HERE, "fake_cli.py")
CLOUD = dict(VORWATCH_AWS_CLI=fake, VORWATCH_AZURE_CLI=fake, VORWATCH_GCP_CLI=fake, VORWATCH_GCP_PROJECT="my-project-1")
out = run("vorwatch-cloudposture", "aws", **CLOUD)[1]
check("cloud is off by default and calls nothing", "not run" in out and not os.path.exists(path("cli.log")), out)
for p, want in (("aws", 8), ("azure", 4), ("gcp", 4)):
    run("vorwatch-cloud", "on", p + "-posture")
    out = run("vorwatch-cloudposture", p, **CLOUD)[1]
    check("%s: planted problems found" % p, out.count("FIND\t") == want and "ERR\t" not in out, out)
    out = run("vorwatch-cloudposture", p, FAKE_MODE="clean", **CLOUD)[1]
    check("%s: clean account is quiet" % p, "FIND\t" not in out and "ERR\t" not in out and "STAT\t" in out, out)
    out = run("vorwatch-cloudposture", p, FAKE_MODE="denied", **CLOUD)[1]
    check("%s: refusal is an error, CLI message not repeated" % p, "ERR\t" in out and "AccessDenied" in out and "SECRETNAME" not in out, out)
with open(path("cli.log")) as f:
    calls = f.read().splitlines()
with open(path("ledger.jsonl")) as f:
    check("every CLI call is in the ledger", len(f.read().splitlines()) == len(calls), len(calls))
check("no changing verb was ever run", all(any(v in c for v in (" get-", " list", " describe-")) for c in calls), calls[:5])
os.remove(path("cli.log"))
out = run("vorwatch-cloudposture", "aws", VORWATCH_OFFLINE="true", **CLOUD)[1]
check("offline blocks cloud", not os.path.exists(path("cli.log")) and "offline" in out, out)
out = run("vorwatch-cloudposture", "aws", VORWATCH_AWS_CLI="no-such-program-x")[1]
check("missing CLI is reported", "ERR\tcloud" in out and "not installed" in out, out)


# ---------------------------------------------------------------- image
def tar(files, gz=False):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, data in files:
            data = data.encode() if isinstance(data, str) else data
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return gzip.compress(buf.getvalue()) if gz else buf.getvalue()


def image(name, layers):
    names = ["blobs/sha256/%d" % i for i in range(len(layers))]
    outer = list(zip(names, layers)) + [("manifest.json", json.dumps([{"RepoTags": ["demo:1"], "Layers": names}]))]
    return write(path(name), tar(outer))


dpkg = ("Package: libssl3\nStatus: install ok installed\nSource: openssl (3.0.1-1)\nVersion: 3.0.1-1+b1\n\n"
        "Package: gone\nStatus: deinstall ok config-files\nVersion: 1\n")
img = image("img.tar", [
    tar([("etc/os-release", 'ID=debian\nVERSION_ID="12"\n'), ("var/lib/dpkg/status", dpkg),
         ("app/package-lock.json", json.dumps({"packages": {"node_modules/lodash": {"version": "4.17.15"}}})),
         ("app/old/requirements.txt", "django==1.0\n"), ("srv/x/requirements.txt", "flask==0.1\n")]),
    tar([("app/old/.wh..wh..opq", ""), ("srv/x/.wh.requirements.txt", ""),
         ("usr/lib/python3/site-packages/requests-2.0.0.dist-info/METADATA", "Name: requests\nVersion: 2.0.0\n\nbody")], gz=True)])
out = run("vorwatch-imagescan", img, "--list")[1]
check("image packages read; source names used; removed files stay removed",
      all(s in out for s in ("Debian:12\topenssl\t3.0.1-1\t", "npm\tlodash\t4.17.15", "PyPI\trequests\t2.0.0"))
      and not any(s in out for s in ("django", "flask", "gone")) and "ERR" not in out, out)

sent = []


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
            return self.answer({"vulns": [{"id": "X-1"}]})
        sent.extend(body["queries"])
        results = []
        for q in body["queries"]:
            if q["package"]["name"] != "openssl":
                results.append({})
            elif "page_token" not in q:
                results.append({"vulns": [{"id": "DSA-1"}], "next_page_token": "p2"})
            else:
                results.append({"vulns": [{"id": "DSA-2"}]})
        self.answer({"results": results})

    def do_GET(self):
        vid = self.path.rsplit("/", 1)[1]
        self.answer({"id": vid, "aliases": ["CVE-2030-" + vid[-1]], "database_specific": {"severity": "high"},
                     "affected": [{"package": {"name": "openssl"}, "ranges": [{"events": [{"fixed": "3.0.2-1"}]}]}]})


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), OSV)
threading.Thread(target=server.serve_forever, daemon=True).start()
base = "http://127.0.0.1:%d" % server.server_address[1]
NOPROXY = dict(VORWATCH_OSV_BASE=base, NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
out = run("vorwatch-imagescan", img, **NOPROXY)[1]
check("image findings, both pages", "DSA-1\tHIGH\t3.0.2-1" in out and "DSA-2" in out and "CVE-2030-2" in out and "ERR" not in out, out)
sent.clear()
out = run("vorwatch-imagescan", img, VORWATCH_OFFLINE="true", **NOPROXY)[1]
check("offline image scan sends nothing and says so", not sent and out.count("were not checked") == 2, out)
out = run("vorwatch-imagescan", img, VORWATCH_OSV_BASE="https://evil.example")[1]
check("OSV address cannot be redirected off this machine", "only point at this machine" in out, out)
server.shutdown()
out = run("vorwatch-imagescan", image("rpm.tar", [tar([("var/lib/rpm/rpmdb.sqlite", "x")])]), "--list")[1]
check("rpm image is reported, not passed", "ERR\tRPM" in out, out)
out = run("vorwatch-imagescan", write(path("junk.tar"), "not a tar"))[1]
check("damaged image is an error", "ERR\t" in out and "did not finish" in out, out)

# ---------------------------------------------------------------- verification
art = write(path("v", "app.bin"), os.urandom(5000))
with open(art, "rb") as f:
    digest = hashlib.sha256(f.read()).hexdigest()
check("sha256 good", run("vorwatch-verify", "sha256", art, digest)[0] == 0)
check("sha256 bad", run("vorwatch-verify", "sha256", art, "0" * 64)[0] == 1)
check("sha256 of a missing file is 'not checked'", run("vorwatch-verify", "sha256", art + "x", digest)[0] == 2)
s = write(path("v", "SHA256SUMS"), digest + "  app.bin\n")
check("sums list", run("vorwatch-verify", "sums", s)[0] == 0)
write(path("v", "BAD"), digest + "  ../../etc/passwd\n")
check("sums cannot leave the folder", run("vorwatch-verify", "sums", path("v", "BAD"))[0] == 2)
write(path("v", "watch.json"), json.dumps([{"file": "app.bin", "sha256": digest}, {"file": "app.bin", "sha256": "1" * 64}]))
code, out = run("vorwatch-verify", "watch", path("v", "watch.json"))
check("watch list reports the changed entry", code == 1 and out.count("FIND\t") == 1 and out.count("OK\t") == 1, out)
other = write(path("v", "other.bin"), "other")


def tool(name, *args, **kw):
    return subprocess.run([shutil.which(name)] + list(args), capture_output=True, timeout=120, cwd=path("v"), **kw)


if shutil.which("openssl"):
    tool("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "k.pem")
    tool("openssl", "ec", "-in", "k.pem", "-pubout", "-out", "pub.pem")
    tool("openssl", "dgst", "-sha256", "-sign", "k.pem", "-out", "app.sig", "app.bin")
    with open(path("v", "app.sig"), "rb") as f:
        write(path("v", "app.b64"), base64.b64encode(f.read()))
    for sig in ("app.sig", "app.b64"):
        check("key signature good " + sig, run("vorwatch-verify", "key", art, path("v", sig), path("v", "pub.pem"))[0] == 0)
    check("key signature wrong file", run("vorwatch-verify", "key", other, path("v", "app.sig"), path("v", "pub.pem"))[0] == 1)
    check("private key is not accepted as public", run("vorwatch-verify", "key", art, path("v", "app.sig"), path("v", "k.pem"))[0] == 2)
else:
    skipped.append("openssl")
if shutil.which("ssh-keygen"):
    tool("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "id")
    tool("ssh-keygen", "-Y", "sign", "-f", "id", "-n", "file", "app.bin")
    with open(path("v", "id.pub")) as f:
        write(path("v", "signers"), "release@example.test " + f.read())
    a = (path("v", "app.bin.sig"), path("v", "signers"), "release@example.test")
    check("ssh signature good", run("vorwatch-verify", "ssh", art, *a)[0] == 0, run("vorwatch-verify", "ssh", art, *a))
    check("ssh signature wrong file", run("vorwatch-verify", "ssh", other, *a)[0] == 1)
else:
    skipped.append("ssh-keygen")
if shutil.which("gpg") and shutil.which("gpgv"):
    os.makedirs(path("v", "gh"), mode=0o700)
    g = ("gpg", "--homedir", "gh", "--batch", "--pinentry-mode", "loopback", "--passphrase", "")
    made = tool(*g, "--quick-generate-key", "test@example.test", "ed25519", "sign", "never")
    listing = tool(*g, "--list-keys", "--with-colons").stdout.decode()
    prints = [l.split(":")[9] for l in listing.splitlines() if l.startswith("fpr:")]
    if prints:
        tool(*g, "--armor", "--output", "pub.asc", "--export")
        tool(*g, "--armor", "--output", "app.asc", "--detach-sign", "app.bin")
        a = (path("v", "app.asc"), path("v", "pub.asc"), prints[0])
        check("gpg signature good", run("vorwatch-verify", "gpg", art, *a)[0] == 0, run("vorwatch-verify", "gpg", art, *a))
        check("gpg signature wrong file", run("vorwatch-verify", "gpg", other, *a)[0] == 1)
        check("gpg other fingerprint", run("vorwatch-verify", "gpg", art, a[0], a[1], "A" * 40)[0] == 1)
    else:
        skipped.append("gpg (could not make a test key: %s)" % made.stderr.decode()[-200:])
    if shutil.which("gpgconf"):
        tool("gpgconf", "--homedir", "gh", "--kill", "all")   # only the agent started for this test folder
else:
    skipped.append("gpg")

# ---------------------------------------------------------------- fleet
for n in ("web1", "web2"):
    write(path(n, "libs-findings.txt"), "OK\tself-test\nFIND\tnpm\tlodash\t4.17.15\tGHSA-x\tHIGH\t4.17.21\t/srv\t\nERR\tpip list failed\nnoise\n")
key = write(path("fleet", "keys", "web1.key"), "k" * 40)
os.makedirs(path("fleet"), exist_ok=True)
run("vorwatch-fleetview", "export", path("fleet", "web1.json"), "--name", "web1", VORWATCH_DIR=path("web1"), VORWATCH_FLEET_KEY_FILE=key)
run("vorwatch-fleetview", "export", path("fleet", "web2.json"), "--name", "web2", VORWATCH_DIR=path("web2"))
code, out = run("vorwatch-fleetview", "view", path("fleet"))
check("fleet view shows both, marks unsigned and missing sources",
      code == 0 and "web1: 1 finding" in out and "web2: 1 finding" in out and "unsigned" in out and "never written" in out
      and "could not check: pip list failed" in out and "noise" not in out, out)
with open(path("fleet", "web1.json")) as f:
    doc = json.load(f)
doc["body"]["sources"]["libs-findings.txt"]["lines"] = []
write(path("fleet", "web1.json"), json.dumps(doc))
code, out = run("vorwatch-fleetview", "view", path("fleet"))
check("changed report is refused", code == 1 and "web1: not signed" in out, out)
os.remove(path("fleet", "web2.json"))
code, out = run("vorwatch-fleetview", "view", path("fleet"))
check("a report that disappears is noticed", "web2: seen before but its report is gone" in out, out)
write(path("fleet", "web3.json"), "{bad")
code, out = run("vorwatch-fleetview", "view", path("fleet"))
check("damaged report is named", "web3: could not be read" in out, out)

shutil.rmtree(TMP, ignore_errors=True)
print("skipped:", ", ".join(skipped) or "nothing")
print("FAILED: %d" % len(failed))
sys.exit(1 if failed else 0)
