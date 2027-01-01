#!/usr/bin/env python3
"""round 7 findings that were still open on 83c49f4: each case below failed there. Loopback and made-up data only."""
import importlib.machinery
import importlib.util
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def ci(folder, home):
    return subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), folder, "--out", os.path.join(home, "o"),
                           "--fail-on", "NONE"], capture_output=True, text=True, timeout=600, env=dict(os.environ, HOME=home))


class Run:
    def __init__(self):
        self.finds, self.errs = [], []

    def find(self, *a):
        self.finds.append(a)

    def err(self, *a):
        self.errs.append(a)

    def late(self, *a):
        return False


def trickle_server(seconds=20):
    """answers a status line, then one byte every half second"""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(40)

    def one(c):
        try:
            c.settimeout(2)
            c.recv(4096)
            c.sendall(b"HTTP/1.1 200 OK\r\n")
            for _ in range(seconds * 2):
                c.sendall(b"X")
                time.sleep(0.5)
        except OSError:
            pass
        finally:
            c.close()

    def serve():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=one, args=(c,), daemon=True).start()
    threading.Thread(target=serve, daemon=True).start()
    return s


class Round8(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def test_webprobe_trickle_and_hsts(self):
        wp = load("vorwatch-webprobe")
        s = trickle_server()
        self.addCleanup(s.close)
        url = "http://127.0.0.1:%d/" % s.getsockname()[1]
        run, start = Run(), time.monotonic()
        wp.probe(run, url, timeout=1)
        self.assertLess(time.monotonic() - start, 10)
        self.assertTrue(run.errs and not run.finds, (run.errs, run.finds))
        os.environ["VORWATCH_PROBE_DELAY"] = "0.1"
        self.addCleanup(os.environ.pop, "VORWATCH_PROBE_DELAY", None)
        run, start = Run(), time.monotonic()
        wp.active(run, url, timeout=1)        # active mode: the same cut on each request
        self.assertLess(time.monotonic() - start, 15)
        self.assertTrue(run.errs, run.errs)
        found = [w for _, w, _, _ in wp.judge([("Strict-Transport-Security", "max-age=000000000000031536000")], True)]
        self.assertFalse([w for w in found if "Strict" in w])

    @unittest.skipIf(os.name != "posix", "the vorwatch command is a shell script for Linux")
    def test_html_is_offline_and_drops_controls(self):
        data = os.path.join(self.d, "data")
        os.makedirs(data)
        with open(os.path.join(data, "alerts.log"), "w") as f:
            f.write("[%s] [ALERT] SSH: login from \x1b]0;x\x07\x1b[2J 203.0.113.9\n" % time.strftime("%Y-%m-%d %H:%M:%S"))
        seen = []
        proxy = socket.socket()
        proxy.bind(("127.0.0.1", 0))
        proxy.listen(20)

        def serve():
            while True:
                try:
                    c, _ = proxy.accept()
                except OSError:
                    return
                seen.append(c.recv(4096).split(b"\r\n")[0])
                c.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                c.close()
        threading.Thread(target=serve, daemon=True).start()
        self.addCleanup(proxy.close)
        p = "http://127.0.0.1:%d" % proxy.getsockname()[1]
        env = dict(os.environ, HOME=self.d, VORWATCH_DIR=data, http_proxy=p, https_proxy=p, HTTP_PROXY=p, HTTPS_PROXY=p)
        env.pop("VORWATCH_OFFLINE", None)
        out = os.path.join(self.d, "page.html")
        r = subprocess.run(["bash", os.path.join(BIN, "vorwatch"), "html", out, "--range", "all"], env=env, cwd=self.d,
                           capture_output=True, text=True, timeout=300)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(seen, [])
        with open(out, "rb") as f:
            page = f.read()
        self.assertIn(b"203.0.113.9", page)
        self.assertFalse([b for b in page if b < 32 and b not in (9, 10)])

    def test_helm_values_unread(self):
        for name, values in (("bomb", None), ("tab", "securityContext:\n\tprivileged: true\n")):
            c = os.path.join(self.d, name, "chart")
            os.makedirs(os.path.join(c, "templates"))
            with open(os.path.join(c, "Chart.yaml"), "w") as f:
                f.write("apiVersion: v2\nname: c\nversion: 0.1.0\n")
            if values is None:
                values = "securityContext:\n  privileged: true\nb0: &b0 [1,1,1,1,1,1,1,1,1,1]\n"
                for i in range(1, 9):
                    values += "b%d: &b%d [%s]\n" % (i, i, ",".join(["*b%d" % (i - 1)] * 10))
            with open(os.path.join(c, "values.yaml"), "w") as f:
                f.write(values)
            with open(os.path.join(c, "templates", "pod.yaml"), "w") as f:
                f.write("apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n  - name: a\n    image: x\n"
                        "    securityContext:\n{{ toYaml .Values.securityContext | indent 6 }}\n")
            r = ci(os.path.join(self.d, name), self.d)
            self.assertIn("values.yaml could not be read", r.stdout + r.stderr, name)

    def test_rule_cut_in_a_long_call_is_reported(self):
        args = ", ".join("a%d" % i for i in range(1000))
        with open(os.path.join(self.d, "big.py"), "w") as f:
            f.write("import requests\nrequests.get(%s, verify=False)\nrequests.get(u, verify=False)\n" % args)
        r = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-coderules"), "rules", "run",
                            os.path.join(ROOT, "rules", "starter.json"), self.d], capture_output=True, text=True, timeout=300,
                           env=dict(os.environ, HOME=self.d))
        self.assertIn("big.py:3", r.stdout)          # what was found is kept
        self.assertIn("big.py has a line too long for rule py-requests-unverified", r.stdout)
        os.environ["VORWATCH_CUSTOM_RULES"] = os.path.join(ROOT, "rules", "starter.json")
        self.addCleanup(os.environ.pop, "VORWATCH_CUSTOM_RULES", None)
        r = ci(self.d, self.d)                        # the same through vorwatch ci with your own rules
        self.assertIn("line too long for rule py-requests-unverified", r.stdout + r.stderr)
        r = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-coderules"), "rules", "test",
                            os.path.join(ROOT, "rules", "starter.json")], capture_output=True, text=True, timeout=300)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_quoted_yes_is_a_string(self):
        for value, want in (('"yes"', 0), ("'on'", 0), ("yes", 1), ("true", 1)):
            d = os.path.join(self.d, "c%d" % len(value) + value.strip("\"'"))
            os.makedirs(d)
            with open(os.path.join(d, "pod.yaml"), "w") as f:
                f.write("apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n  - name: a\n    image: x\n"
                        "    securityContext:\n      privileged: %s\n" % value)
            r = ci(d, self.d)
            self.assertEqual((r.stdout + r.stderr).lower().count("runs privileged"), want, value)

    def test_templates(self):
        for name in ("templates/ci/github-actions.yml", "ci-templates/github-actions.yml"):
            with open(os.path.join(ROOT, name), encoding="utf-8") as f:
                self.assertIn("::warning title=Vorwatch::library advisories were not checked", f.read(), name)
        with open(os.path.join(ROOT, "integrations", "github-action", "pr-review", "vorwatch-pr-review.yml"), encoding="utf-8") as f:
            text = f.read()
        self.assertNotIn('python3 "$GITHUB_WORKSPACE', text)
        self.assertIn('python3 -I "$GITHUB_WORKSPACE', text)

    @unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0 and shutil.which("unshare"), "needs root and unshare")
    def test_install_refuses_linked_share_folder(self):
        # private mount namespace: /usr/local is an empty tmpfs and /etc an overlay, so nothing real is written
        for x in ("upper", "work", "target"):
            os.makedirs(os.path.join(self.d, x))
        script = ('mount -t tmpfs t /usr/local && mount -t overlay overlay -o lowerdir=/etc,upperdir=%(d)s/upper,workdir=%(d)s/work /etc'
                  ' || exit 99; mkdir -p /usr/local/bin /usr/local/share; ln -s %(d)s/target /usr/local/share/vorwatch;'
                  ' cd %(root)s && bash install.sh --defaults' % {"d": self.d, "root": ROOT})
        r = subprocess.run(["unshare", "-m", "--propagation", "private", "bash", "-c", script], capture_output=True, text=True,
                           timeout=300, env=dict(os.environ, HOME=self.d))
        if r.returncode == 99:
            self.skipTest("mounts are not allowed here")
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertIn("is a link", r.stderr)
        self.assertEqual(os.listdir(os.path.join(self.d, "target")), [])


if __name__ == "__main__":
    unittest.main()
