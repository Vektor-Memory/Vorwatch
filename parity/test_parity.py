"""python test_parity.py  - runs every parity helper on the vulnerable and clean fixtures. No outside network."""
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.environ.get("VORWATCH_BIN_DIR") or os.path.join(HERE, "..", "bin")


_TMP = tempfile.TemporaryDirectory()
subprocess.run([sys.executable, os.path.join(HERE, "make_fixtures.py")], env=dict(os.environ, VORWATCH_FIXTURES=_TMP.name),
               check=True, capture_output=True, timeout=60)


def fixture(side, *parts):
    return os.path.join(_TMP.name, side, *parts)


def run(helper, side, *args, **extra):
    env = dict(os.environ, VORWATCH_SYS_ROOT=fixture(side), VORWATCH_PAR_ROOTS=fixture(side, "srv"),
               VORWATCH_BIN_DIR=BIN, VORWATCH_PAR_NO_PIP="1", **extra)
    r = subprocess.run([sys.executable, os.path.join(BIN, helper)] + list(args), capture_output=True, text=True, env=env, timeout=120)
    assert r.returncode == 0 and not r.stderr, r.stderr
    rows = [l.split("\t") for l in r.stdout.splitlines()]
    assert rows[0] == ["OK", "self-test"], r.stdout
    return [x for x in rows if x[0] == "FIND"], [x for x in rows if x[0] == "ERR"], r.stdout


class Parity(unittest.TestCase):
    def check(self, helper, expected, args=lambda side: [], allow_low=False):
        finds, errors, out = run(helper, "vulnerable", *args("vulnerable"))
        text = "\n".join(f[4] for f in finds)
        for want in expected:
            self.assertIn(want, text)
        self.assertEqual(errors, [])
        # extra-tier results carry a note and a placeholder field
        self.assertTrue(all(len(f) == 7 or (len(f) == 9 and f[7].startswith("extra tier")) for f in finds))
        self.assertNotIn("fake123456", out)
        finds, errors, _ = run(helper, "clean", *args("clean"))
        finds = [f for f in finds if not (len(f) == 9 and f[7].startswith("extra tier"))]
        self.assertEqual(([f for f in finds if not (allow_low and f[2] == "LOW")], errors), ([], []))

    def test_config(self):
        self.check("vorwatch-confscan", [
            "image runs as root", "piped straight", "written into the image", "not pinned", "writable by everyone", "exposes SSH",
            "container runs privileged", "Docker socket", "host network or processes", "powerful capability", "database port",
            "into the compose file", "folder listing", "old TLS", "uses alias", "announces its version", "status page",
            "service runs as root", "into the unit file", "into the PM2 file", "watches files", "debugger",
            "pod runs privileged", "pod shares the host", "allowed to run as root", "into a manifest",
            "whole internet", "made public", "encryption at rest", "into Terraform"])

    def test_ci_and_git(self):
        self.check("vorwatch-cicheck", ["third-party action", "pinned to a tag", "checks out the pull request", "write everything",
                                        "pasted into a shell", "self-hosted", "piped into a shell", "environment file is committed",
                                        "private key is committed"])

    def test_deps(self):   # a native build script stays LOW on the clean side
        self.check("vorwatch-deprisk", ["expresss", "reqeusts", "straight from", "downloads or decodes", "listed as malware"],
                   lambda side: ["--osv", fixture(side, "libs-findings.txt")], allow_low=True)

    def test_deps_says_what_it_could_not_check(self):
        _, errors, out = run("vorwatch-deprisk", "clean")
        self.assertEqual(errors, [])   # a note in the coverage list, not a failed check
        self.assertIn("STAT\tnot run: known-malware entries", out)

    def test_sbom_and_licences(self):
        with tempfile.TemporaryDirectory() as t:
            for side, lic, marked in (("vulnerable", "GPL-3.0", True), ("clean", "Apache-2.0", False)):
                out, rep = os.path.join(t, side + ".json"), os.path.join(t, side + ".txt")
                run("vorwatch-sbom", side, "--out", out, "--licences", rep)
                with open(out) as f:
                    bom = json.load(f)
                by = {c["name"]: c for c in bom["components"]}
                self.assertEqual((bom["bomFormat"], bom["specVersion"]), ("CycloneDX", "1.5"))
                self.assertEqual(by["@s/gpl"]["purl"], "pkg:npm/%40s/gpl@1.0.0")
                self.assertEqual(by["@s/gpl"]["licenses"][0]["license"]["id"], lic)
                self.assertEqual(by["lodash"]["licenses"][0]["license"]["id"], "MIT")
                with open(rep) as f:
                    self.assertEqual("strong copyleft" in f.read(), marked)

    def test_chain_helper(self):
        with tempfile.TemporaryDirectory() as t:
            f = os.path.join(t, "f.txt")
            with open(f, "w") as h:
                h.write("FIND\tcode\tHIGH\t%s:1\trequest input reaches exec\tw\tf\n" % fixture("vulnerable", "srv", "app", "a.js"))
            # nothing runs or serves the fixture here, so no chain may appear; joining itself is in the self-test
            finds, _, _ = run("vorwatch-attackpath", "vulnerable", f)
            self.assertEqual(finds, [])
            _, errors, _ = run("vorwatch-attackpath", "clean")
            self.assertIn("no findings file", errors[0][2])

    def test_web(self):
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(s):
                s.send_response(200)
                good = s.path == "/good"
                headers = [("Content-Type", "text/html"), ("Set-Cookie", "session=SECRETVALUE" + ("; HttpOnly; SameSite=Strict" if good else ""))]
                headers += [("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"), ("X-Content-Type-Options", "nosniff")] \
                    if good else [("X-Powered-By", "x")]
                for k, v in headers:
                    s.send_header(k, v)
                s.end_headers()

            def version_string(s):
                return "web"

            def log_message(s, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            url = "http://127.0.0.1:%d/" % srv.server_address[1]
            finds, errors, out = run("vorwatch-webprobe", "clean", VORWATCH_PROBE_URLS=url + "bad")
            self.assertEqual((len(finds), errors), (5, []), out)
            self.assertNotIn("SECRETVALUE", out)
            finds, errors, out = run("vorwatch-webprobe", "clean", VORWATCH_PROBE_URLS=url + "good")
            self.assertEqual((finds, errors), ([], []), out)
            _, errors, _ = run("vorwatch-webprobe", "clean", VORWATCH_PROBE_URLS="http://example.com/")
            self.assertIn("only loopback", errors[0][2])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_missing_folder_is_reported(self):
        _, errors, _ = run("vorwatch-cicheck", "nosuch")
        self.assertIn("was not found", errors[0][2])


if __name__ == "__main__":
    unittest.main()
