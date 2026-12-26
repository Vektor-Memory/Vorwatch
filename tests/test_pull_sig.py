"""Registry pull against a mock registry on this machine, and signature checks against a stand-in cosign."""
import gzip
import hashlib
import http.server
import importlib.machinery
import importlib.util
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import threading

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
failed = []


def report(name, ok, out=""):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)
        print(out[-2000:])


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


layer = io.BytesIO()
with tarfile.open(fileobj=layer, mode="w") as t:
    for name, data in (("etc/os-release", b"ID=alpine\nVERSION_ID=3.19.0\n"),
                       ("lib/apk/db/installed", b"P:musl\nV:1.2.4-r2\no:musl\n\n")):
        info = tarfile.TarInfo(name)
        info.size = len(data)
        t.addfile(info, io.BytesIO(data))
layer = gzip.compress(layer.getvalue())
config = json.dumps({"history": []}).encode()
manifest = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                       "config": {"digest": sha(config), "size": len(config)},
                       "layers": [{"digest": sha(layer), "size": len(layer)}]}).encode()
index = json.dumps({"schemaVersion": 2, "manifests": [
    {"digest": sha(manifest), "size": len(manifest), "platform": {"os": "linux", "architecture": a}}
    for a in ("amd64", "arm64")]}).encode()
blobs = {sha(config): config, sha(layer): layer}
state = {"tamper": False, "auth_seen": []}


class Mock(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body=b"", headers=()):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        auth = self.headers.get("Authorization")
        if self.path.startswith("/token"):
            state["auth_seen"].append(auth)
            return self.send(200, b'{"token":"tkn"}')
        if self.path.startswith("/cdn/"):
            state["auth_seen"].append(("cdn", auth))
            data = blobs[self.path[5:]]
            return self.send(200, data[:-1] + b"X" if state["tamper"] and data == layer else data)
        if auth != "Bearer tkn":
            port = self.server.server_address[1]
            return self.send(401, headers=[("WWW-Authenticate",
                                            'Bearer realm="http://127.0.0.1:%d/token",service="mock"' % port)])
        ref = self.path.rsplit("/", 1)[1]
        if "/manifests/" in self.path:
            body = index if ref == "1" else manifest if ref == sha(manifest) else None
            return self.send(200, body) if body else self.send(404)
        known = next((k for k in blobs if k == ref), None)      # the header is built from our own key
        if known is None:
            return self.send(404)
        # another host name, as a blob store would be
        return self.send(307, headers=[("Location", "http://localhost:%d/cdn/%s" % (self.server.server_address[1], known))])


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Mock)
threading.Thread(target=server.serve_forever, daemon=True).start()
host = "127.0.0.1:%d" % server.server_address[1]
ref = host + "/team/app:1"

with tempfile.TemporaryDirectory(prefix="vwsig-") as tmp:
    env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
    env.update(VORWATCH_DIR=os.path.join(tmp, "state"), VORWATCH_CONFIG=os.path.join(tmp, "none"),
               VORWATCH_CLOUD_CONF=os.path.join(tmp, "cloud.conf"))

    def run(helper, *args, **extra):
        p = subprocess.run([sys.executable, os.path.join(BIN, helper)] + list(args), capture_output=True, text=True,
                           env=dict(env, **extra), timeout=120)
        return p.returncode, p.stdout + p.stderr

    rc, out = run("vorwatch-pull", ref, "--list")
    report("pull is off by default", rc == 2 and "is off" in out and not state["auth_seen"], out)
    with open(env["VORWATCH_CLOUD_CONF"], "w") as f:
        f.write("VORWATCH_CLOUD_REGISTRY_PULL=on\nVORWATCH_CLOUD_SIGNATURE_VERIFY=on\n")
    rc, out = run("vorwatch-pull", ref, "--list")
    report("pulled and scanned", rc == 0 and "musl" in out and sha(index) in out and "of 2 platforms" in out, out)
    report("no sign-in sent without a named host", state["auth_seen"][0] is None, str(state["auth_seen"]))
    report("sign-in not carried to the blob host", all(a == ("cdn", None) for a in state["auth_seen"][1:]),
           str(state["auth_seen"]))
    del state["auth_seen"][:]
    rc, out = run("vorwatch-pull", ref, "--list", VORWATCH_REGISTRY_HOST=host, VORWATCH_REGISTRY_USER="u",
                  VORWATCH_REGISTRY_PASSWORD="p")
    report("sign-in sent to the named registry only", rc == 0 and str(state["auth_seen"][0]).startswith("Basic ")
           and ("cdn", None) in state["auth_seen"], str(state["auth_seen"]))
    if os.name == "posix":   # the command line turns some STAT words into "not checked" (exit 2)
        p = subprocess.run(["bash", os.path.join(BIN, "vorwatch"), "image", "--pull", ref, "--list"],
                           capture_output=True, text=True, env=env, timeout=120)
        report("command line ends with 0 on a clean pull", p.returncode == 0 and "musl" in p.stdout, p.stdout + p.stderr)
    saved = os.path.join(tmp, "saved.tar")
    rc, out = run("vorwatch-pull", ref, "--out", saved)
    report("saved as a tar", rc == 0 and os.path.isfile(saved), out)
    mine = os.path.join(tmp, "keep.tar.layer")
    with open(mine, "w") as f:
        f.write("mine")
    rc, out = run("vorwatch-pull", ref, "--out", os.path.join(tmp, "keep.tar"))
    with open(mine) as f:
        report("a file named like the old part file is kept", rc == 0 and f.read() == "mine", out)
    rc, out = run("vorwatch-pull", ref, "--out", mine)
    with open(mine) as f:
        report("an existing file is not replaced", rc == 2 and f.read() == "mine", out)
    state["tamper"] = True
    bad = os.path.join(tmp, "bad.tar")
    rc, out = run("vorwatch-pull", ref, "--out", bad)
    report("changed layer refused", rc == 2 and "does not match its digest" in out and not os.path.exists(bad), out)
    state["tamper"] = False
    rc, out = run("vorwatch-pull", host + "/team/app@sha256:" + "0" * 64, "--list")
    report("unknown digest not scanned", rc == 2 and "PKG" not in out, out)
    rc, out = run("vorwatch-pull", ref, "--list", VORWATCH_PULL_MAX_MB="0")
    report("size cap", rc == 2 and "limit" in out, out)
    rc, out = run("vorwatch-pull", ref, "--list", VORWATCH_OFFLINE="true")
    report("offline blocks", rc == 2 and "offline" in out, out)

    release, sig, pub = (os.path.join(tmp, n) for n in ("app.bin", "app.sig", "k.pub"))
    for p in (release, sig, pub):
        with open(p, "w") as f:
            f.write("x")
    who = ["--identity", "a@example.org", "--issuer", "https://issuer.example"]
    rc, out = run("vorwatch-sigverify", "image", ref, *who, VORWATCH_COSIGN=os.path.join(tmp, "absent"))
    report("no cosign: image not verified", rc == 2 and "NOT verified" in out and "OK\t" not in out, out)
    rc, out = run("vorwatch-sigverify", "release", release, "--signature", sig, "--key", pub,
                  VORWATCH_COSIGN=os.path.join(tmp, "absent"))
    report("no cosign: junk key never verifies", rc != 0 and "OK\t" not in out, out)
    rc, out = run("vorwatch-sigverify", "image", ref, "--identity", "a@example.org")
    report("identity without issuer refused", rc == 2 and "OK\t" not in out, out)
    if os.name == "posix":
        fake = os.path.join(tmp, "cosign")
        with open(fake, "w") as f:
            f.write('#!/bin/sh\necho "$@" >>"%s"\ncase "$FAKE" in\n'
                    ' good) echo \'[{"critical":{"image":{"docker-manifest-digest":"sha256:abc"}}}]\';;\n'
                    ' bad) echo "Error: no matching signatures" >&2; exit 1;;\n'
                    ' who) echo "Error: failed to verify certificate identity: no matching CertificateIdentity found" >&2; exit 1;;\n'
                    ' *) echo "Error: dial tcp: no route" >&2; exit 1;;\nesac\n' % os.path.join(tmp, "args"))
        os.chmod(fake, 0o700)
        for word, code, text in (("good", 0, "cosign verified"), ("bad", 1, "FIND\tverify\tHIGH"), ("who", 1, "FIND\tverify\tHIGH"),
                                 ("net", 2, "NOT verified")):
            rc, out = run("vorwatch-sigverify", "image", ref, *who, VORWATCH_COSIGN=fake, FAKE=word)
            report("cosign %s" % word, rc == code and text in out and (word == "good" or "OK\t" not in out), out)
        with open(os.path.join(tmp, "args")) as f:
            args = f.read()
        report("cosign got the exact identity", "--certificate-identity a@example.org" in args
               and "ignore-tlog" not in args, args)
        rc, out = run("vorwatch-sigverify", "release", release, "--bundle", sig, "--key", pub, "--no-tlog",
                      VORWATCH_COSIGN=fake, FAKE="good")
        report("skipped log is said", rc == 0 and "log NOT checked" in out, out)

sl = importlib.machinery.SourceFileLoader("vwsigv", os.path.join(BIN, "vorwatch-sigverify"))
sv = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwsigv", sl))
sl.exec_module(sv)
# cosign 3.1.7's words for a signature by another identity
report("wrong identity is a failure", bool(sv.FAILED.search(
    "Error: failed to verify certificate identity: no matching CertificateIdentity found, last error: expected SAN value")))

loader = importlib.machinery.SourceFileLoader("vwpull", os.path.join(BIN, "vorwatch-pull"))
vw = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwpull", loader))
loader.exec_module(vw)


def refused(call, *args):
    try:
        call(*args)
    except vw.PullError:
        return True
    return False


bad = ("127.0.0.2", "10.1.2.3", "192.168.0.1", "169.254.169.254", "100.100.100.200", "168.63.129.16", "0.0.0.0",
       "[::1]", "[::ffff:127.0.0.1]", "[fd00:ec2::254]", "[64:ff9b::a9fe:a9fe]")
report("internal addresses refused", all(refused(vw.check_url, "https://%s/x" % h, False) for h in bad))
real = vw.resolve
vw.resolve = lambda host, port: {"evil.invalid": ["93.184.216.34", "10.0.0.1"], "good.invalid": ["93.184.216.34"]}[host]
report("checked after DNS", refused(vw.check_url, "https://evil.invalid/x", False)
       and not refused(vw.check_url, "https://good.invalid/x", False)
       and not refused(vw.check_url, "https://evil.invalid/x", False, "evil.invalid"))
report("checked again when connecting", refused(vw.connect_public, ("evil.invalid", 443)))
vw.resolve = real

server.shutdown()
sys.exit(1 if failed else 0)
