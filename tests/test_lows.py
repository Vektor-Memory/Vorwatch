"""python tests/test_lows.py - six low findings. Everything stays in a throwaway folder."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
BIN = os.path.join(ROOT, "bin")


def put(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def py(*args, **env):
    return subprocess.run([sys.executable] + list(args), capture_output=True, text=True, timeout=120, env=dict(os.environ, **env))


class Lows(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.t = os.path.realpath(tmp.name)

    def test_view_reads_what_pull_keeps(self):
        body = {"format": 1, "server": "a", "time": 1, "sources": {"app-findings.txt": {"checked": 1, "cut": False, "lines": []}}, "pad": "x" * 16900000}
        put(os.path.join(self.t, "a.json"), json.dumps({"body": body}))
        r = py(os.path.join(BIN, "vorwatch-fleetview"), "view", self.t, "--json", VORWATCH_FLEET_KEY_FILE="")
        self.assertEqual(json.loads(r.stdout)[0]["problem"], "", r.stdout[:300])

    def test_quoted_yes_is_not_privileged(self):
        pod = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n  - name: a\n    image: x\n    securityContext:\n      privileged: %s\n"
        for value, found in (('"yes"', False), ("'on'", False), ("yes", True), ("true", True)):
            code = "import importlib.machinery as m, sys; c = m.SourceFileLoader('c', sys.argv[1]).load_module(); print(sorted({k for k, _ in c.kubernetes(sys.argv[2])}))"
            r = py("-B", "-c", code, os.path.join(BIN, "vorwatch-confscan"), pod % value)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual("k-priv" in r.stdout, found, value + r.stdout)

    def test_cut_rule_says_so(self):
        big = "requests.get(url, %s, verify=False)\n" % ", ".join("a%d=1" % i for i in range(300))
        put(os.path.join(self.t, "s", "a.py"), big)
        r = py(os.path.join(BIN, "vorwatch-coderules"), "rules", "run", os.path.join(ROOT, "rules", "starter.json"), os.path.join(self.t, "s"))
        self.assertIn("too long for rule py-requests-unverified", r.stdout + r.stderr)

    @unittest.skipIf(os.name != "posix", "shell script")
    def test_install_refuses_a_linked_share(self):
        with open(os.path.join(ROOT, "install.sh"), encoding="utf-8") as f:
            text = f.read()
        start = text.index("_no_linked_share() {")
        guard = text[start:text.index("\n}\n", start) + 3] + '_no_linked_share "$1"\n'
        os.mkdir(os.path.join(self.t, "real"))
        os.symlink(os.path.join(self.t, "real"), os.path.join(self.t, "share"))
        for name, code in (("share", 1), ("real", 0)):
            r = subprocess.run(["bash", "-c", guard, "x", os.path.join(self.t, name)], capture_output=True, text=True)
            self.assertEqual(r.returncode, code, r.stderr)

    @unittest.skipIf(os.name != "posix", "shell script")
    def test_html_does_not_fetch(self):
        with open(os.path.join(BIN, "vorwatch-web"), encoding="utf-8") as f:
            self.assertIn('VORWATCH_NO_FETCH=1 bash "$VW" report', f.read())
        with open(os.path.join(BIN, "vorwatch"), encoding="utf-8") as f:
            text = f.read()
        start = text.index("\n_gate() {")
        gate = text[start:text.index("\n}\n", start) + 3]
        r = subprocess.run(["bash", "-c", "_helper_bin() { echo x; }; _cloud() { return 0; }\n" + gate + "_gate kev"],
                           env={"PATH": "/usr/bin:/bin", "VORWATCH_NO_FETCH": "1"})
        self.assertEqual(r.returncode, 1)

    @unittest.skipIf(os.name != "posix", "shell script")
    def test_purge_keeps_the_users_files(self):
        with open(os.path.join(BIN, "vorwatch"), encoding="utf-8") as f:
            text = f.read()
        start = text.index("_purge_data() {")
        code = "ok() { echo \"$*\"; }; warn() { echo \"$*\"; }\n" + text[start:text.index("\ncmd_uninstall", start)] + '\n_purge_dir "$1"\n'
        for extra in ((), ("notes.txt", "sub/mine.txt")):
            d = os.path.join(self.t, "vorwatch-%d" % len(extra))
            for n in (".vorwatch-data", "baseline.txt", "alerts.log", "notify-state/x") + extra:
                put(os.path.join(d, n), "x\n")
            subprocess.run(["bash", "-c", code, "x", d], check=True, capture_output=True)
            self.assertEqual(os.path.exists(d), bool(extra))
            for n in extra:
                self.assertTrue(os.path.isfile(os.path.join(d, n)))
            self.assertFalse(os.path.exists(os.path.join(d, "baseline.txt")))


if __name__ == "__main__":
    unittest.main()
