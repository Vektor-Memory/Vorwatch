"""OCI layout and docker save tars built here; --list only, so nothing leaves the machine."""
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
TMP = tempfile.mkdtemp(prefix="vwoci-")
failed = []


def check(name, ok, detail=""):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)
        print(detail)


def tar(entries):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as t:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return out.getvalue()


def run(data):
    path = os.path.join(TMP, "image.tar")
    with open(path, "wb") as f:
        f.write(data)
    return subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-ociscan"), path, "--list"],
                          capture_output=True, text=True).stdout


layer = tar([("etc/os-release", b"ID=debian\nVERSION_ID=12\n"),
             ("var/lib/dpkg/status", b"Package: bash\nStatus: install ok installed\nVersion: 5.2-1\n\n"),
             ("app/requirements.txt", b"flask==2.0.0\n")])
blobs = {}


def add(data):
    digest = hashlib.sha256(data).hexdigest()
    blobs[digest] = data
    return {"digest": "sha256:" + digest, "size": len(data)}


manifest = add(json.dumps({"config": add(b'{"history": []}'), "layers": [add(layer)]}).encode())
attest = add(b'{"layers": []}')
attest["annotations"] = {"vnd.docker.reference.type": "attestation-manifest"}
index = json.dumps({"manifests": [attest, manifest]}).encode()


def oci(changed=None):
    return tar([("index.json", index), ("oci-layout", b'{"imageLayoutVersion":"1.0.0"}')]
               + [("blobs/sha256/" + d, changed if changed and d == manifest["digest"][7:] else v) for d, v in blobs.items()])


out = run(oci())
check("OCI layout: system packages", "PKG\tDebian:12\tbash\t5.2-1" in out, out)
check("OCI layout: application lockfile", "PKG\tPyPI\tflask\t2.0.0" in out, out)
out = run(oci(b'{"layers": []}'))
check("a changed manifest is refused and said", "does not match its digest" in out and "PKG\t" not in out, out)
out = run(tar([("manifest.json", json.dumps([{"Config": "c.json", "Layers": ["l.tar"]}]).encode()), ("c.json", b"{}"), ("l.tar", layer)]))
check("docker save tar still works", "PKG\tDebian:12\tbash" in out, out)
out = run(tar([("x", b"y")]))
check("another tar is an error, not clean", "ERR\t" in out, out)
shutil.rmtree(TMP)
sys.exit(1 if failed else 0)
