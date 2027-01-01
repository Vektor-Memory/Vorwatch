#!/usr/bin/env python3
"""vorwatch-webprobe on a site the user declares as their own (G21): one verified GET and nothing else.
No test leaves this machine: the name lookup is replaced, and every connection is led to a server on 127.0.0.1."""
import http.server
import importlib.machinery
import importlib.util
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_l = importlib.machinery.SourceFileLoader("wp", os.path.join(ROOT, "bin", "vorwatch-webprobe"))
wp = importlib.util.module_from_spec(importlib.util.spec_from_loader("wp", _l))
_l.exec_module(wp)
PUBLIC = "93.184.215.14"
REAL_CONNECT = socket.create_connection


class Site(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.asked.append((self.command, self.path, dict(self.headers.items())))
        status = {"/moved": 302, "/refused": 403}.get(self.path, 200)
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "https://www.example.com/next?t=secret")
        self.send_header("Content-Type", "text/html")
        self.send_header("Set-Cookie", "sid=VALUEHIDDEN; Secure")
        self.end_headers()
        self.wfile.write(b'<script src="http://cdn.example.test/a.js"></script><a href="/deeper">x</a>')

    def version_string(self):
        return "web"

    def log_message(self, *a):
        pass


class Server(http.server.ThreadingHTTPServer):
    def __init__(self, context):
        super().__init__(("127.0.0.1", 0), Site)
        self.context, self.asked, self.connections = context, [], 0

    def get_request(self):
        s, address = super().get_request()
        self.connections += 1
        return self.context.wrap_socket(s, server_side=True, do_handshake_on_connect=False), address

    def handle_error(self, *a):
        pass


@unittest.skipUnless(shutil.which("openssl"), "no openssl to make a throwaway certificate")
class OwnSite(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.top = tempfile.mkdtemp()
        cls.addClassCleanup(shutil.rmtree, cls.top, True)
        cls.crt, key, cnf = (os.path.join(cls.top, n) for n in ("c.pem", "k.pem", "ssl.cnf"))
        with open(cnf, "w") as f:
            f.write("[req]\ndistinguished_name=dn\n[dn]\n[ext]\nbasicConstraints=critical,CA:TRUE\n"
                    "subjectAltName=DNS:example.com\nsubjectKeyIdentifier=hash\n")
        subprocess.run(["openssl", "req", "-config", cnf, "-extensions", "ext", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-days", "90", "-subj", "/CN=example.com", "-keyout", key, "-out", cls.crt], check=True, capture_output=True)
        cls.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.context.load_cert_chain(cls.crt, key)

    def setUp(self):
        self.server = Server(self.context)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.port, self.lookups, self.peers = self.server.server_address[1], [], []

    def scan(self, urls, own="example.com", leads_to=(PUBLIC,), trusted=True, **env):
        def lookup(host, port, *a, **k):
            self.lookups.append(host)
            return [(socket.AF_INET6 if ":" in x else socket.AF_INET, socket.SOCK_STREAM, 6, "", (x, port)) for x in leads_to]

        def connect(address, timeout=5, *a):
            self.peers.append(address)
            with mock.patch("socket.getaddrinfo", REAL_LOOKUP):
                return REAL_CONNECT(("127.0.0.1", self.port), timeout)

        settings = {"VORWATCH_PROBE_URLS": urls, "VORWATCH_PROBE_OWN_HOSTS": own, "VORWATCH_PROBE_ACTIVE": "true",
                    "VORWATCH_CLOUD_CONF": os.path.join(self.top, "none"), "VORWATCH_CONFIG": os.path.join(self.top, "none"),
                    "VORWATCH_OFFLINE": "", "SSL_CERT_FILE": self.crt if trusted else os.path.join(self.top, "none")}
        settings.update(env)
        run = wp.vwp.Run()
        with mock.patch.dict(os.environ, settings), mock.patch("socket.getaddrinfo", lookup), \
                mock.patch("socket.create_connection", connect):
            wp.scan(run)
        return run

    def test_one_verified_get(self):
        # listed twice, and with the active checks on: still one connection and one request
        run = self.scan("https://example.com/ https://example.com/")
        self.assertEqual([(m, p) for m, p, _ in self.server.asked], [("GET", "/")])
        self.assertEqual(self.server.asked[0][2], {"Host": "example.com", "Accept-Encoding": "identity",
                                                   "User-Agent": "vorwatch-probe", "Connection": "close"})
        self.assertEqual((self.server.connections, self.lookups, self.peers), (1, ["example.com"], [(PUBLIC, 443)]))
        whats = " / ".join(f[3] for f in run.finds)
        for part in ("Strict-Transport-Security", "Content-Security-Policy", "cookie sid lacks HttpOnly, SameSite",
                     "1 script, frame, style or form"):
            self.assertIn(part, whats)
        self.assertNotIn("VALUEHIDDEN", repr(run.finds))
        self.assertEqual({f[2] for f in run.finds}, {"https://example.com/"})
        self.assertEqual(run.errors, [])
        self.assertTrue([s for s in run.stats if "not run: active checks" in s], run.stats)

    def test_another_port_and_path(self):
        self.scan("https://example.com:8443/shop")
        self.assertEqual(self.peers, [(PUBLIC, 8443)])
        self.assertEqual([(p, h["Host"]) for _, p, h in self.server.asked], [("/shop", "example.com:8443")])

    def test_redirect_is_not_followed(self):
        run = self.scan("https://example.com/moved")
        self.assertEqual([p for _, p, _ in self.server.asked], ["/moved"])
        self.assertTrue([s for s in run.stats if "redirects to www.example.com (not followed" in s], run.stats)
        self.assertNotIn("secret", repr(run.stats))
        whats = " / ".join(f[3] for f in run.finds)
        self.assertIn("Strict-Transport-Security", whats)       # still matters on a redirect
        for page_only in ("Content-Security-Policy", "framed", "nosniff", "plain HTTP on"):
            self.assertNotIn(page_only, whats)

    def test_a_refusing_answer_is_said(self):
        run = self.scan("https://example.com/refused")
        self.assertIn("status 403", run.errors[0][1])

    def test_refused_before_any_lookup(self):
        for url, own in (("https://example.com/", ""),                          # off by default
                         ("https://www.example.com/", "example.com"),           # exact match only
                         ("https://example.com/", "www.example.com"),
                         ("https://example.com.other.test/", "example.com"),
                         ("https://example.com./", "example.com"),
                         ("https://www.example.com/", "*.example.com *"),
                         ("http://example.com/", "example.com"),                # https only
                         ("ftp://example.com/", "example.com"),
                         ("https://user:pw@example.com/", "example.com"),
                         ("https://example.com@other.test/", "example.com"),
                         ("https://example.com/|other.test", "example.com"),
                         ("https://example.com/?next=1", "example.com"),
                         ("https://192.0.2.1/", "192.0.2.1"),                   # names only
                         ("https://[2001:db8::1]/", "2001:db8::1"),
                         ("https://intranet/", "intranet")):
            with self.subTest(url=url, own=own):
                run = self.scan(url, own)
                self.assertEqual((self.lookups, self.peers, run.finds), ([], [], []))
                self.assertEqual(len(run.errors), 1, run.errors)
                self.assertIn("was not tested", run.errors[0][1])
                self.assertNotIn("user:pw", run.errors[0][1])

    def test_private_targets_are_refused(self):
        for found in (["127.0.0.1"], ["10.0.0.5"], ["192.168.1.1"], ["172.16.0.1"], ["100.64.0.1"], ["169.254.169.254"],
                      ["168.63.129.16"], ["0.0.0.0"], ["::1"], ["fe80::1"], ["fd00::1"], ["::ffff:10.0.0.5"],
                      ["64:ff9b::a00:5"], [PUBLIC, "10.0.0.5"], []):
            with self.subTest(found=found):
                run = self.scan("https://example.com/", leads_to=found)
                self.assertEqual((self.peers, run.finds), ([], []))
                self.assertIn("refused", run.errors[0][1])

    def test_certificate_must_verify_before_anything_is_asked(self):
        run = self.scan("https://example.com/", trusted=False)
        self.assertEqual([f[1] for f in run.finds], ["HIGH"])
        self.assertIn("did not pass verification", run.finds[0][3])
        run = self.scan("https://other.example.com/", "other.example.com")      # trusted, but for another name
        self.assertEqual([f[1] for f in run.finds], ["HIGH"])
        self.assertIn("ostname mismatch", run.finds[0][3])
        self.assertEqual(self.server.asked, [])

    def test_offline_mode(self):
        run = self.scan("https://example.com/", VORWATCH_OFFLINE="true")
        self.assertEqual((self.lookups, self.peers), ([], []))
        self.assertIn("offline mode is on", run.errors[0][1])

    def test_slow_handshake_is_cut(self):
        quiet = socket.socket()
        self.addCleanup(quiet.close)
        quiet.bind(("127.0.0.1", 0))
        quiet.listen(1)

        def trickle():
            c, _ = quiet.accept()
            try:
                c.sendall(b"\x16\x03\x03\x40\x00")      # a long record that arrives one byte at a time
                for _ in range(60):
                    c.sendall(b"\x02")
                    time.sleep(0.3)
            except OSError:
                pass
            c.close()

        threading.Thread(target=trickle, daemon=True).start()
        self.port, start, probe = quiet.getsockname()[1], time.monotonic(), wp.probe
        with mock.patch.object(wp, "probe", lambda run, entry: probe(run, entry, 1)):
            run = self.scan("https://example.com/")
        self.assertLess(time.monotonic() - start, 10)
        self.assertTrue(run.errors and not run.finds, (run.errors, run.finds))


REAL_LOOKUP = socket.getaddrinfo

if __name__ == "__main__":
    unittest.main()
