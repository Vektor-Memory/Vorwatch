#!/usr/bin/env python3
"""vorwatch fleet pull with a stand-in ssh: nothing is contacted."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB = os.path.join(ROOT, "bin", "vorwatch-web")

SSH = r'''#!/usr/bin/env bash
cmd="${@: -1}"; target="${@: -2:1}"; name="${cmd##* }"
case "$target" in
  *@down) exit 255 ;;
  *@liar) name=other ;;
esac
printf '{"body": {"server": "%s"}}' "$name"
'''


@unittest.skipIf(os.name == "nt", "needs a POSIX shell")
class Pull(unittest.TestCase):
    def test_pull(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "ssh"), "w", newline="\n") as f:
            f.write(SSH)
        os.chmod(os.path.join(d, "ssh"), 0o755)
        conf, out = os.path.join(d, "fleet.conf"), os.path.join(d, "out")
        with open(conf, "w", newline="\n") as f:
            f.write("# servers\nweb1 u@up\ngone u@down\nliar u@liar\n../bad u@up\nopt -oProxyCommand=x@up\nlast u@up 2222")
        os.mkdir(out)
        with open(os.path.join(out, "gone.json"), "w") as f:
            f.write("earlier")
        env = dict(os.environ, PATH=d + os.pathsep + os.environ["PATH"], VORWATCH_FLEET=conf)
        r = subprocess.run(["bash", WEB, "fleet", "pull", out], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertEqual(sorted(n for n in os.listdir(out) if not n.startswith(".")), ["gone.json", "last.json", "web1.json"])
        with open(os.path.join(out, "gone.json")) as f:
            self.assertEqual(f.read(), "earlier")
        with open(os.path.join(out, "web1.json")) as f:
            self.assertEqual(json.load(f)["body"]["server"], "web1")
        self.assertIn("skipped bad line: ../bad", r.stderr)
        self.assertIn("skipped bad line: opt", r.stderr)
        os.symlink(out, os.path.join(d, "link"))
        r = subprocess.run(["bash", WEB, "fleet", "pull", os.path.join(d, "link") + "/"], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 2, r.stderr)
        # "link/." and "link//" name the same link
        for form in ("link/.", "link//", "link/./"):
            r = subprocess.run(["bash", WEB, "fleet", "pull", form], env=env, cwd=d, capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 2, form + r.stderr)

    def test_hostile_failed_and_slow(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "ssh"), "w", newline="\n") as f:
            f.write(SSH.replace('''printf '{"body": {"server": "%s"}}' "$name"''',
                                'case "$target" in *@inf) printf \'{"body":{"format":1,"server":"%s","time":1e999,"sources":{}}}\' "$name"; exit 0 ;;\n'
                                '  *@slow) sleep 30; exit 0 ;; esac\n'
                                'printf \'{"body": {"format": 1, "server": "%s", "time": %s, "sources": {"app-findings.txt": {"checked": 4000000000, "cut": false, "lines": []}}}}\' "$name" "$(date +%s)"'))
        os.chmod(os.path.join(d, "ssh"), 0o755)
        conf, out = os.path.join(d, "fleet.conf"), os.path.join(d, "out")
        with open(conf, "w", newline="\n") as f:
            f.write("web1 u@up\ninf u@inf\nnew u@down\nslow u@slow\n")
        env = dict(os.environ, PATH=d + os.pathsep + os.environ["PATH"], VORWATCH_FLEET=conf, VORWATCH_FLEET_TIMEOUT="3")
        r = subprocess.run(["bash", WEB, "fleet", "pull", out], env=env, capture_output=True, text=True, timeout=25)
        self.assertIn("slow: not collected", r.stderr)          # a host that never answers is cut at the limit
        view = os.path.join(ROOT, "bin", "vorwatch-fleetview")
        r = subprocess.run([sys.executable, "-I", view, "view", out, "--json"], capture_output=True, text=True, timeout=60)
        self.assertNotIn("Traceback", r.stderr)
        rows = {x["server"]: x for x in json.loads(r.stdout)}
        self.assertTrue(rows["inf"]["problem"])                  # a hostile time does not stop the view
        self.assertEqual(rows["web1"]["problem"], "")
        self.assertIn("never collected", rows["new"]["problem"])
        self.assertEqual(r.returncode, 1)
        # web1 worked, then fails: its old report is no longer shown as current
        with open(conf, "w", newline="\n") as f:
            f.write("web1 u@down\n")
        subprocess.run(["bash", WEB, "fleet", "pull", out], env=env, capture_output=True, text=True, timeout=60)
        r = subprocess.run([sys.executable, "-I", view, "view", out, "--json"], capture_output=True, text=True, timeout=60)
        self.assertIn("not current", {x["server"]: x for x in json.loads(r.stdout)}["web1"]["problem"])
        # and once it answers again, the mark goes
        with open(conf, "w", newline="\n") as f:
            f.write("web1 u@up\n")
        subprocess.run(["bash", WEB, "fleet", "pull", out], env=env, capture_output=True, text=True, timeout=60)
        r = subprocess.run([sys.executable, "-I", view, "view", out, "--json"], capture_output=True, text=True, timeout=60)
        self.assertEqual({x["server"]: x for x in json.loads(r.stdout)}["web1"]["problem"], "")

    def test_hostile_and_failed(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "ssh"), "w", newline="\n") as f:
            f.write(SSH.replace('printf \'{"body": {"server": "%s"}}\' "$name"',
                                'case "$target" in *@inf) printf \'{"body":{"format":1,"server":"%s","time":1e999,"sources":{}}}\' "$name"; exit 0 ;; esac\n'
                                'printf \'{"body": {"format": 1, "server": "%s", "time": %s, "sources": {"app-findings.txt": {"checked": 4000000000, "cut": false, "lines": []}}}}\' "$name" "$(date +%s)"'))
        os.chmod(os.path.join(d, "ssh"), 0o755)
        conf, out = os.path.join(d, "fleet.conf"), os.path.join(d, "out")
        with open(conf, "w", newline="\n") as f:
            f.write("web1 u@up\ninf u@inf\nnew u@down\n")
        env = dict(os.environ, PATH=d + os.pathsep + os.environ["PATH"], VORWATCH_FLEET=conf)
        subprocess.run(["bash", WEB, "fleet", "pull", out], env=env, capture_output=True, text=True, timeout=60)
        view = os.path.join(ROOT, "bin", "vorwatch-fleetview")
        r = subprocess.run([sys.executable, "-I", view, "view", out, "--json"], capture_output=True, text=True, timeout=60)
        self.assertNotIn("Traceback", r.stderr)
        rows = {x["server"]: x for x in json.loads(r.stdout)}
        self.assertTrue(rows["inf"]["problem"])           # a hostile time does not stop the view
        self.assertIn("never collected", rows["new"]["problem"])
        self.assertEqual(r.returncode, 1)
        # web1 worked, then fails: its old report is no longer shown as current
        with open(conf, "w", newline="\n") as f:
            f.write("web1 u@down\n")
        subprocess.run(["bash", WEB, "fleet", "pull", out], env=env, capture_output=True, text=True, timeout=60)
        r = subprocess.run([sys.executable, "-I", view, "view", out, "--json"], capture_output=True, text=True, timeout=60)
        self.assertIn("not current", {x["server"]: x for x in json.loads(r.stdout)}["web1"]["problem"])
        # an output folder that is a link is refused
        os.symlink(out, os.path.join(d, "link"))
        r = subprocess.run(["bash", WEB, "fleet", "pull", os.path.join(d, "link")], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 2)

    def test_pull_remembers_report_times(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "ssh"), "w", newline="\n") as f:
            f.write(SSH.replace('printf \'{"body": {"server": "%s"}}\' "$name"',
                                'printf \'{"body": {"format": 1, "server": "%s", "time": %s, "sources": {"app-findings.txt": {"checked": 4000000000, "cut": false, "lines": []}}}}\' "$name" "${target%@*}"'))
        os.chmod(os.path.join(d, "ssh"), 0o755)
        conf, out = os.path.join(d, "fleet.conf"), os.path.join(d, "out")
        env = dict(os.environ, PATH=d + os.pathsep + os.environ["PATH"], VORWATCH_FLEET=conf)
        for stamp in ("200", "100"):       # the second answer is an older report put back
            with open(conf, "w", newline="\n") as f:
                f.write("web1 %s@up\n" % stamp)
            r = subprocess.run(["bash", WEB, "fleet", "pull", out], env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(os.path.join(out, ".seen")) as f:
                self.assertEqual(json.load(f), {"web1": 200})

    def test_silent_host_is_cut_off(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "ssh"), "w", newline="\n") as f:
            f.write("#!/bin/sh\nexec sleep 30\n")
        os.chmod(os.path.join(d, "ssh"), 0o755)
        conf = os.path.join(d, "fleet.conf")
        with open(conf, "w", newline="\n") as f:
            f.write("quiet u@host\n")
        env = dict(os.environ, PATH=d + os.pathsep + os.environ["PATH"], VORWATCH_FLEET=conf, VORWATCH_FLEET_TIMEOUT="2")
        r = subprocess.run(["bash", WEB, "fleet", "pull", os.path.join(d, "out")], env=env, capture_output=True, text=True, timeout=20)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("quiet: not collected", r.stderr)

    def test_silent_host_does_not_hold_the_fleet_page(self):
        # `vorwatch fleet` (the 24-hour page) had no limit: one silent server held the run, and cron runs piled up
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "ssh"), "w", newline="\n") as f:
            f.write("#!/bin/sh\nexec sleep 30\n")
        os.chmod(os.path.join(d, "ssh"), 0o755)
        conf = os.path.join(d, "fleet.conf")
        with open(conf, "w", newline="\n") as f:
            f.write("quiet u@host\n")
        env = dict(os.environ, PATH=d + os.pathsep + os.environ["PATH"], VORWATCH_FLEET=conf, VORWATCH_FLEET_TIMEOUT="2")
        r = subprocess.run(["bash", WEB, "fleet", os.path.join(d, "page.html")], env=env, capture_output=True, text=True, timeout=20)
        self.assertIn("quiet: did not answer", r.stderr)
        with open(os.path.join(d, "page.html"), encoding="utf-8") as f:
            self.assertIn("did not answer", f.read())

    def test_html_drops_control_bytes(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "data"))
        with open(os.path.join(d, "data", "alerts.log"), "w", encoding="utf-8") as f:
            f.write("[2026-12-26 10:00:00] [ALERT] SSH: login from \x1b]0;x\x07\x1b[2J\x08 203.0.113.9\n")
        env = dict(os.environ, HOME=d, VORWATCH_DIR=os.path.join(d, "data"), VORWATCH_CONFIG=os.path.join(d, "none"))
        subprocess.run(["bash", WEB, "html", os.path.join(d, "r.html"), "--range", "all"], env=env, cwd=d,
                       capture_output=True, text=True, timeout=120)
        with open(os.path.join(d, "r.html"), "rb") as f:
            page = f.read()
        self.assertIn(b"203.0.113.9", page)
        self.assertEqual([c for c in page if c < 32 and c not in (9, 10)], [])


if __name__ == "__main__":
    unittest.main()
