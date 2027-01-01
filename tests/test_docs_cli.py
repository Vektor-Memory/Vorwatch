#!/usr/bin/env python3
"""Round 8: commands run as docs/COMMANDS.md shows them. Invented data, offline, no network."""
import importlib.machinery
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
_l = importlib.machinery.SourceFileLoader("vwdb8", os.path.join(BIN, "vorwatch-osvdb"))
db = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwdb8", _l))
_l.exec_module(db)


def record(vid, name):
    a = {"package": {"ecosystem": "npm", "name": name},
         "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]}
    return {"id": vid, "modified": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "affected": [a]}


def lockfile(folder, name):
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, "package-lock.json"), "w") as f:
        json.dump({"lockfileVersion": 3, "packages": {"": {"dependencies": {name: "^1"}},
                                                       "node_modules/" + name: {"version": "1.0.0"}}}, f)


@unittest.skipIf(os.name != "posix", "the vorwatch command is a shell script for Linux")
class Cli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        t = self.t = self.tmp.name
        self.app = os.path.join(t, "app")
        lockfile(self.app, "padleftx")
        lockfile(os.path.join(t, "elsewhere"), "padrightx")   # outside the configured folder
        os.makedirs(os.path.join(t, "home"))
        zipped = os.path.join(t, "a.zip")
        with zipfile.ZipFile(zipped, "w") as z:
            z.writestr("a.json", json.dumps(record("T-IN", "padleftx")))
            z.writestr("b.json", json.dumps(record("T-OUT", "padrightx")))
        db.sync(os.path.join(t, "db"), "npm", zipped)
        self.conf = os.path.join(t, "vorwatch.conf")
        with open(self.conf, "w") as f:   # the folders come only from the config file, as on a server
            f.write('VORWATCH_LIB_ROOTS="%s"\nVORWATCH_APP_DIRS="%s"\nVORWATCH_OSV_DB="%s"\n'
                    % (self.app, self.app, os.path.join(t, "db")))
        os.chmod(self.conf, 0o600)
        self.env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.path.join(t, "home"),
                    "VORWATCH_DIR": os.path.join(t, "data"), "VORWATCH_CONFIG": self.conf,
                    "VORWATCH_CLOUD_CONF": os.path.join(t, "cloud.conf"),
                    "http_proxy": "http://127.0.0.1:9", "https_proxy": "http://127.0.0.1:9"}

    def run_cli(self, *args, cwd=None):
        return subprocess.run(["bash", os.path.join(BIN, "vorwatch")] + list(args), env=self.env, cwd=cwd,
                              capture_output=True, text=True, timeout=300)

    def test_libs_uses_the_folders_of_the_config_file(self):
        r = self.run_cli("libs")
        self.assertIn("T-IN", r.stdout, r.stdout + r.stderr)
        self.assertNotIn("T-OUT", r.stdout, "VORWATCH_LIB_ROOTS in vorwatch.conf was ignored")
        self.assertNotIn("elsewhere", r.stdout)

    def test_k8s_files_alone_reports_a_privileged_pod_in_the_named_folder(self):
        for name in ("k8s", "other"):
            os.makedirs(os.path.join(self.t, name))
            with open(os.path.join(self.t, name, "pod.yaml"), "w") as f:
                f.write("apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  containers:\n  - name: c\n"
                        "    image: nginx:1.27\n    securityContext: {privileged: true}\n")
        self.env["VORWATCH_PAR_ROOTS"] = self.t
        r = self.run_cli("k8s", "files", os.path.join(self.t, "k8s"))
        self.assertIn("runs a privileged container", r.stdout, r.stdout + r.stderr)
        self.assertNotIn(os.path.join(self.t, "other"), r.stdout, "the folder given was not the one checked")

    def test_triage_decide_refuses_a_package_without_its_ecosystem(self):
        r = self.run_cli("triage", "decide", "CVE-2099-0002", "lodash", "not_affected",
                         "--justification", "code_not_reachable", "--detail", "x")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("npm:lodash", r.stderr)
        r = self.run_cli("triage", "decide", "CVE-2099-0002", "npm:lodash", "not_affected",
                         "--justification", "code_not_reachable", "--detail", "x")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_sbom_keeps_licences_beside_the_sbom(self):
        cwd = os.path.join(self.t, "cwd")
        os.makedirs(cwd)
        mine = os.path.join(cwd, "licences.txt")
        with open(mine, "w") as f:
            f.write("my own notes\n")
        out = os.path.join(self.t, "out", "s.cdx.json")
        os.makedirs(os.path.dirname(out))
        r = self.run_cli("sbom", "--out", out, cwd=cwd)
        self.assertTrue(os.path.exists(out), r.stdout + r.stderr)
        self.assertTrue(os.path.exists(os.path.join(self.t, "out", "licences.txt")))
        with open(mine) as f:
            self.assertEqual(f.read(), "my own notes\n", "a licences.txt in the current folder was written over")

    def test_ai_scan_show_takes_the_path_as_given(self):
        with open(os.path.join(self.app, "a.py"), "w") as f:
            f.write("print(1)\n")
        for show in ("a.py", "./a.py", os.path.join(self.app, "a.py")):
            r = self.run_cli("ai-scan", self.app, "--show", show)
            self.assertEqual(r.returncode, 0, "%s: %s" % (show, r.stderr))
            self.assertIn("print(1)", r.stdout)
        r = self.run_cli("ai-scan", self.app, "--show", "/etc/hostname")
        self.assertEqual(r.returncode, 2)

    def test_ci_online_libs_with_an_offline_database_says_nothing_was_sent(self):
        self.env["VORWATCH_OSV_DB"] = os.path.join(self.t, "db")
        r = self.run_cli("ci", self.app, "--out", os.path.join(self.t, "ci"), "--online-libs")
        self.assertIn("offline database", r.stdout, r.stdout + r.stderr)
        self.assertNotIn("sent to api.osv.dev", r.stdout)
        self.assertIn("T-IN", r.stdout + open(os.path.join(self.t, "ci", "vorwatch-triage.json")).read())


class Dispatch(unittest.TestCase):
    def test_every_command_that_is_let_through_is_dispatched(self):
        with open(os.path.join(BIN, "vorwatch"), encoding="utf-8") as f:
            text = f.read()
        allowed = set(re.search(r"\n  (baseline\|check\|report\|[a-z0-9|-]+)\) ;;\n", text).group(1).split("|"))
        tail = text[text.rindex('case "${1:-help}" in'):]
        dispatched = set()
        for m in re.finditer(r"(?m)^  ([a-z0-9|-]+)\)", tail):
            dispatched |= set(m.group(1).split("|"))
        dispatched -= {"version", "--version", "-v"}
        self.assertEqual(sorted(dispatched - allowed), [], "dispatched, but answered 'unknown command' first")
        self.assertEqual(sorted(allowed - dispatched), [], "let through, but not dispatched")


class Context(unittest.TestCase):
    @unittest.skipIf(os.name != "posix", "the stand-in systemctl is a shell script; systemd is Linux only")
    def test_systemctl_errors_stay_out_of_the_results(self):
        with tempfile.TemporaryDirectory() as t:
            fake = os.path.join(t, "systemctl")
            with open(fake, "w") as f:
                f.write("#!/bin/sh\necho 'System has not been booted with systemd' >&2\nexit 1\n")
            os.chmod(fake, stat.S_IRWXU)
            code = ("import importlib.machinery, importlib.util, sys\n"
                    "l = importlib.machinery.SourceFileLoader('c', %r)\n"
                    "m = importlib.util.module_from_spec(importlib.util.spec_from_loader('c', l)); l.exec_module(m)\n"
                    "c = m.Live.__new__(m.Live); c.sys_root = ''\n"
                    "print(c.active('nginx'))\n") % os.path.join(BIN, "vorwatch-context")
            r = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=60,
                               env={"PATH": t + os.pathsep + os.environ.get("PATH", "")})
            self.assertEqual(r.stdout.strip(), "False", r.stdout + r.stderr)
            self.assertNotIn("booted", r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
