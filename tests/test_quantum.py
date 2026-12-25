"""Quantum readiness: made-up ssh, sshd and openssl answers, and made-up sshd_config files."""
import importlib.machinery
import importlib.util
import os
import shutil
import sys
import tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("q", os.path.join(BIN, "vorwatch-quantum"))
q = importlib.util.module_from_spec(importlib.util.spec_from_loader("q", loader))
loader.exec_module(q)
failed = []
TMP = tempfile.mkdtemp(prefix="vwq-")
PEM = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"


def check(name, ok, detail=""):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)
        print("      " + str(detail)[:700])


def scan(ssh="10.0", openssl="3.5.6", sshd=None, pq="yes", files=None, urls="", bits=2048, sig="sha256WithRSAEncryption",
         end="Jan  1 00:00:00 2099 GMT"):
    def fake(args, timeout=6):
        if args[:2] == ["ssh", "-V"]:
            return 0, "OpenSSH_%sp1, x" % ssh
        if args[-1] == "version":
            return 0, "OpenSSL %s 1 Jan 2026" % openssl
        if args[-1] == "-T":
            return (0, "port 22\nkexalgorithms %s\n" % sshd) if sshd else (1, "")
        if "-groups" in args:
            return {"yes": (0, "Negotiated TLS1.3 group: X25519MLKEM768\n"), "no": (1, "sslv3 alert handshake failure"),
                    "odd": (None, "")}[pq]
        return 0, PEM

    def fake_x509(args, data, timeout=6):
        return 0, ("Signature Algorithm: %s\nNot After : %s\nPublic Key Algorithm: rsaEncryption\nPublic-Key: (%d bit)\n"
                   % (sig, end, bits))

    # without an sshd -T answer the config files are read: never this machine's own
    root = "" if sshd else tempfile.mkdtemp(dir=TMP)
    if files is not None:
        for path, data in files.items():
            os.makedirs(os.path.dirname(root + path), exist_ok=True)
            with open(root + path, "w") as f:
                f.write(data)
    q.run_cmd, q.run_cmd_input, q.shutil.which = fake, fake_x509, lambda n: n
    os.environ["VORWATCH_SYS_ROOT"], os.environ["VORWATCH_PROBE_URLS"] = root, urls
    run = q.vwp.Run()
    q.check(run)
    return run, " | ".join(f[2] + ": " + f[3] for f in run.finds), " | ".join(run.stats)


CONF = "/etc/ssh/sshd_config"
check("self-test passes", q.self_test() is None, q.self_test())
r, f, s = scan(sshd="mlkem768x25519-sha256,curve25519-sha256")
check("sshd -T with a hybrid method is quiet", not f and "offers post-quantum" in s, f + s)
r, f, s = scan(sshd="curve25519-sha256")
check("classical only is noted, as LOW", "no post-quantum" in f and {x[1] for x in r.finds} == {"LOW"}, f)
for label, ssh, conf, noted in (
        ("old server defaults", "8.9", "Port 22\n", True), ("9.6 defaults", "9.6", "Port 22\n", False),
        ("config replaces the list", "10.0", "KexAlgorithms curve25519-sha256\n", True),
        ("config removes hybrids", "10.0", "KexAlgorithms -mlkem*,sntrup*\n", True),
        ("first value wins", "10.0", "KexAlgorithms mlkem768x25519-sha256\nKexAlgorithms curve25519-sha256\n", False),
        ("Match block is ignored", "10.0", "Port 22\nMatch User a\n KexAlgorithms curve25519-sha256\n", False)):
    r, f, s = scan(ssh=ssh, files={CONF: conf})
    check(label, ("no post-quantum" in f) == noted, f + s)
r, f, s = scan(files={CONF: "Include /etc/ssh/d/*.conf\n", "/etc/ssh/d/a.conf": "KexAlgorithms curve25519-sha256\n"})
check("included file is followed", "no post-quantum" in f, f + s)
r, f, s = scan(files={})
check("no server is not checked, not a finding", not f and "not checked: SSH server" in s, f + s)
URL = "https://127.0.0.1/|example.com"
r, f, s = scan(sshd="mlkem768x25519-sha256", urls=URL)
check("working hybrid TLS and certificate are reported", not f and "hybrid key exchange works" in s and "2048 bit" in s, f + s)
r, f, s = scan(sshd="mlkem768x25519-sha256", urls=URL, pq="no")
check("site without hybrid is noted", "no hybrid" in f, f + s)
r, f, s = scan(sshd="mlkem768x25519-sha256", urls=URL, pq="odd")
check("unclear answer is not checked", not f and "no clear answer" in s, f + s)
r, f, s = scan(sshd="mlkem768x25519-sha256", urls=URL, openssl="3.0.13", pq="no")
check("old openssl says not checked", not f and "cannot test it" in s and "certificate: key" in s, f + s)
r, f, s = scan(sshd="mlkem768x25519-sha256", urls=URL, bits=1024, sig="sha1WithRSAEncryption", end="Jan  1 00:00:00 2000 GMT")
check("weak and expired certificate, all LOW", len(r.finds) == 3 and {x[1] for x in r.finds} == {"LOW"}, f)
r, f, s = scan(urls="https://10.0.0.1/")
check("other machines are never contacted", "only loopback" in s and "certificate: key" not in s, s)
check("nothing raises an error or alert", not r.errors, r.errors)
shutil.rmtree(TMP, ignore_errors=True)
sys.exit(1 if failed else 0)
