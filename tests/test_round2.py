#!/usr/bin/env python3
"""Outside test round 2: a gap is never a pass; deleted secret files; a bare request value sent back; file integrity."""
import json, os, shutil, subprocess, sys, tempfile, unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
if not os.path.isdir(os.path.join(ROOT, "bin")):    # the layout with a package folder
    ROOT = os.path.join(ROOT, "package")
BIN = os.path.join(ROOT, "bin")


class Round2(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(self.repo)
        self.env = dict(os.environ, HOME=self.tmp, VORWATCH_DIR=self.tmp + "/data", VORWATCH_CONFIG=self.tmp + "/no.conf",
                        VORWATCH_CLOUD_CONF=self.tmp + "/cloud.conf", VORWATCH_OFFLINE="true", PYTHONDONTWRITEBYTECODE="1")
        for k in ("GITHUB_BASE_REF", "CI_COMMIT_BRANCH", "CI_MERGE_REQUEST_DIFF_BASE_SHA"):
            self.env.pop(k, None)

    def write(self, name, text):
        with open(os.path.join(self.repo, name), "w", encoding="utf-8") as f:
            f.write(text)

    def run_py(self, tool, *args):
        return subprocess.run([sys.executable, os.path.join(BIN, tool)] + list(args), env=self.env, capture_output=True,
                              text=True, timeout=600)

    def ci(self, *more):
        return self.run_py("vorwatch-ci", self.repo, "--out", self.tmp + "/out", *more)

    def test_incomplete_scan_does_not_pass(self):
        self.write("a.py", "x = 1\n")
        self.assertEqual(self.ci().returncode, 0)
        self.write("big.py", "# pad\n" * 250000)
        self.write("package-lock.json", "{broken")
        r = self.ci()
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertIn("INCOMPLETE", r.stdout)
        self.assertIn("package-lock.json could not be read", r.stdout)
        self.assertEqual(self.ci("--allow-incomplete").returncode, 0)

    @unittest.skipUnless(shutil.which("git"), "needs git")
    def test_deleted_env_file_is_found_in_history(self):
        def git(*a):
            subprocess.run(["git", "-C", self.repo, "-c", "user.name=t", "-c", "user.email=t@t.invalid"] + list(a),
                           check=True, capture_output=True)
        git("init", "-q")
        self.write("old.env", "OLD_SECRET=" + "hunter2" * 3 + "\nDEBUG=true\nAPI_KEY=\n")
        git("add", "-f", "old.env")
        git("commit", "-qm", "a")
        git("rm", "-q", "old.env")
        git("commit", "-qm", "b")
        r = self.run_py("vorwatch-deepsecrets", "history", self.repo, "--json")
        found = json.loads(r.stdout)["findings"]
        self.assertEqual([(f["path"], f["line"]) for f in found], [("old.env", 1)])
        self.assertNotIn("hunter2", r.stdout)

    def test_bare_request_value_sent_back(self):
        self.write("a.js", "const express = require('express');\nconst app = express();\n"
                           "app.get('/x', (req, res) => res.send(req.query.q));\n")
        r = self.ci("--fail-on", "MEDIUM")
        self.assertIn("MEDIUM input is sent back as HTML", r.stdout)
        self.assertNotIn("not shown to come from a request", r.stdout)

    @unittest.skipUnless(sys.platform.startswith("linux"), "needs Linux")
    def test_file_integrity_count(self):
        data = self.tmp + "/data"
        os.makedirs(data)
        load = 'set -u; eval "$(sed \'/^case "${1:-help}" in$/,$d\' "$0")"; set +u; cmd_status'

        def status(lines):
            with open(data + "/baseline.txt", "w") as f:
                f.write("# captured x\n## file_hashes\n" + lines)
            return subprocess.run(["bash", "-c", load, BIN + "/vorwatch"], env=self.env, capture_output=True,
                                  text=True, timeout=300).stdout
        self.assertIn("File integrity watches nothing", status(""))
        self.assertIn("(2 files watched)", status("aa /etc/a\nbb /etc/b\n"))


    def test_unwritable_report_folder_is_said(self):
        self.write("a.py", "x = 1\n")
        blocker = os.path.join(self.tmp, "file")
        open(blocker, "w").close()
        r = self.run_py("vorwatch-ci", self.repo, "--out", blocker + "/out")
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("Traceback", r.stderr)
        self.assertIn("--out", r.stderr)

    @unittest.skipUnless(sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid(), "needs Linux, not root")
    def test_unreadable_config_is_not_a_syntax_error(self):
        conf = self.tmp + "/locked.conf"
        open(conf, "w").close()
        os.chmod(conf, 0)
        r = subprocess.run(["bash", BIN + "/vorwatch", "status"], env=dict(self.env, VORWATCH_CONFIG=conf),
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 2)
        self.assertIn("cannot be read", r.stderr)
        self.assertNotIn("syntax error", r.stderr)

    def test_wizard_does_not_claim_success_when_scheduling_fails(self):
        with open(ROOT + "/install.sh") as f:
            self.assertIn("if ! /usr/local/bin/vorwatch install; then", f.read())


if __name__ == "__main__":
    unittest.main()
