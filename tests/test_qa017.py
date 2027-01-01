#!/usr/bin/env python3
"""Regressions from the 0.17.0 first-time-user QA. Linux only. Run: python3 tests/test_qa017.py"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "bin")
KEY = "AKIA" + "Q" * 16


@unittest.skipIf(os.name == "nt", "needs a Linux shell")
class Qa(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.data = os.path.join(self.tmp, "data")
        self.env = dict(os.environ, HOME=self.tmp, VORWATCH_DIR=self.data, VORWATCH_CONFIG=self.tmp + "/none.conf",
                        VORWATCH_CLOUD_CONF=self.tmp + "/cloud.conf", PYTHONDONTWRITEBYTECODE="1",
                        VORWATCH_OFFLINE="true")   # no test may call out
        for k in ("GITHUB_BASE_REF", "CI_COMMIT_BRANCH", "CI_MERGE_REQUEST_DIFF_BASE_SHA"):
            self.env.pop(k, None)

    def vw(self, *args, **env):
        return subprocess.run(["bash", BIN + "/vorwatch"] + list(args), cwd=self.tmp, env=dict(self.env, **env),
                              capture_output=True, text=True, timeout=300, stdin=subprocess.DEVNULL)

    def put(self, rel, text):
        path = os.path.join(self.tmp, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path

    def test_help_and_bad_options_do_nothing(self):
        for cmd in ("baseline", "check", "libs", "install", "uninstall", "posture", "quantum", "sbom", "evidence", "schedule", "probe"):
            r = self.vw(cmd, "--help")
            self.assertEqual(r.returncode, 0, cmd)
            self.assertIn("vorwatch " if cmd not in ("iam",) else "vorwatch", r.stdout, cmd)
        for args in (("check", "--bogus"), ("posture", "--bogus"), ("bogus",), ("report", "--range"), ("report", "--range", "x")):
            self.assertEqual(self.vw(*args).returncode, 2, args)
        self.assertEqual(os.listdir(self.tmp), [])

    def test_mistyped_options_are_refused(self):
        for args in (("html", "--bogus"), ("html", "r.html", "--bogus"), ("sbom", "--bogus"), ("sbom", "--out"),
                     ("sbom", "--out", "--licences"), ("keycheck", "--dryrun"), ("iam", "--bogus")):
            r = self.vw(*args)
            self.assertEqual(r.returncode, 2, (args, r.stdout, r.stderr))
            self.assertIn("Nothing was done", r.stderr, args)
        left = [n for _, _, names in os.walk(self.tmp) for n in names]
        self.assertEqual([n for n in left if n.startswith("-") or n in ("r.html", "sbom.cdx.json", "outbound.jsonl")], [])

    def test_every_command_has_its_own_usage_lines(self):
        for cmd in ("html", "rules", "probe"):
            r = self.vw(cmd, "--help")
            self.assertEqual(r.returncode, 0, cmd)
            self.assertTrue(r.stdout.startswith("Usage:\n  vorwatch " + cmd), (cmd, r.stdout[:100]))

    def test_direct_helpers_help_writes_nothing(self):
        for name in ("vorwatch-sbom", "vorwatch-appscan", "vorwatch-libscan", "vorwatch-eolscan", "vorwatch-iam"):
            r = subprocess.run([sys.executable, BIN + "/" + name, "--help"], cwd=self.tmp, env=self.env,
                               capture_output=True, text=True, timeout=30)
            self.assertEqual((r.returncode, os.listdir(self.tmp)), (0, []), name)

    def test_nothing_never_checked_reads_as_clean(self):
        self.put("data/libs-error-state.txt", "OSV.dev could not be reached\n")
        self.put("data/libs-stats.txt", "")
        r = self.vw("report", VORWATCH_VULN_SCAN="false", VORWATCH_KEV_SCAN="false")
        self.assertNotIn("no known vulnerabilities", r.stdout)
        self.assertIn("libraries: OSV.dev could not be reached", r.stdout)
        self.put("data/app-raw.txt", "OK\tself-test\n")
        for cmd in ("evidence", "triage"):
            r = self.vw(cmd)
            self.assertIn("OSV.dev could not be reached", r.stdout, cmd)
            self.assertEqual(r.returncode, 2, cmd)

    def test_failures_exit_nonzero(self):
        for args in (("image", "/nonexist"), ("iam", "cloud", "/nonexist"), ("runtime", "/nonexist"),
                     ("inventory", "policy", "/nonexist"), ("report", "--email")):
            self.assertNotEqual(self.vw(*args).returncode, 0, args)

    def test_sbom_uses_the_configured_folders(self):
        self.put("lib/package-lock.json", json.dumps({"lockfileVersion": 2, "packages": {"node_modules/lodash": {"version": "4.17.4"}}}))
        out = self.tmp + "/s.json"
        self.vw("sbom", "--out", out, VORWATCH_LIB_ROOTS=self.tmp + "/lib")
        with open(out, encoding="utf-8") as f:
            self.assertIn("lodash", f.read())

    def test_app_results_are_saved_and_set_aside_is_marked(self):
        self.put("web/.env", "SECRET_KEY=abc123456789\n")
        env = {"VORWATCH_WEB_ROOTS": self.tmp + "/web", "VORWATCH_APP_DIRS": self.tmp + "/web", "VORWATCH_ADMIN_URLS": "none"}
        self.assertIn(".env", self.vw("app", **env).stdout)
        with open(self.data + "/app-raw.txt", encoding="utf-8") as f:
            self.assertIn("environment file in a web folder", f.read())
        ident = json.loads(self.vw("triage", "--json").stdout)["findings"][0]["id"]
        self.assertEqual(self.vw("triage", "ignore", ident, "--days", "5", "--reason", "test fixture").returncode, 0)
        self.assertIn("[set aside]", self.vw("app", **env).stdout)
        self.assertIn("[set aside]", self.vw("report", VORWATCH_VULN_SCAN="false").stdout)

    def test_taint_reports_an_inline_handler(self):
        self.put("t/server.js", "const cp=require('child_process');\napp.get('/p',(req,res)=>{cp.exec('ping '+req.query.host)})\n")
        r = self.vw("taint", self.tmp + "/t")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("server.js:2", r.stdout)

    def test_extra_tier_is_counted_and_every_surface_agrees(self):
        self.put("app/util.py", "import hashlib\n\n\ndef short_name(data):\n    return hashlib.md5(data).hexdigest()\n")
        self.put("app/users.py", "import hashlib\n\n\ndef hash_password(password):\n    return hashlib.md5(password).hexdigest()\n")
        env = {"VORWATCH_APP_DIRS": self.tmp + "/app", "VORWATCH_WEB_ROOTS": "none", "VORWATCH_ADMIN_URLS": "none",
               "VORWATCH_VULN_SCAN": "false", "VORWATCH_SYS_ROOT": self.tmp + "/root"}   # never this machine's own cron or units
        r = self.vw("app", **env)
        self.assertIn("users.py", r.stdout)
        self.assertNotIn("util.py", r.stdout)
        self.assertIn("1 more result(s) in the extra tier", r.stdout)
        self.assertIn("util.py", self.vw("app", "--extra-tier", **env).stdout)
        for args in (("report",), ("triage",), ("evidence",)):
            out = self.vw(*args, **env).stdout
            self.assertIn("users.py", out, args)
            self.assertNotIn("util.py", out, args)
            self.assertIn("1 more result(s) in the extra tier", " ".join(out.split()), args)
            self.assertIn("util.py", self.vw(*(args + ("--extra-tier",)), **env).stdout, args)
        with open(self.data + "/app-scan.json", encoding="utf-8") as f:
            board = json.load(f)
        self.assertEqual((len(board["findings"]), board["extraTier"]["count"]), (1, 1))
        sarif = json.loads(self.vw("sarif", self.data + "/app-raw.txt", **env).stdout)["runs"][0]
        self.assertEqual((len(sarif["results"]), sarif["properties"]["extraTierNotListed"]), (1, 1))
        ask = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "t", "version": "1"}}}]
        ask += [{"jsonrpc": "2.0", "id": i + 2, "method": "tools/call", "params": {"name": "list_findings", "arguments": a}}
                for i, a in enumerate(({}, {"include_extra_tier": True}))]
        r = subprocess.run([sys.executable, BIN + "/vorwatch-mcp", "--data", self.data], input="".join(json.dumps(a) + "\n" for a in ask),
                           env=self.env, capture_output=True, text=True, timeout=60)
        got = [json.loads(l) for l in r.stdout.splitlines()]
        lists = [json.loads(g["result"]["content"][0]["text"].split("\n\n", 1)[1]) for g in got if g.get("id") in (2, 3)]
        self.assertEqual([(x["total_open"], x["extra_tier"]["not_listed"]) for x in lists], [(1, 1), (2, 0)])

    def test_pull_request_cannot_hide_its_findings(self):
        repo = self.tmp + "/repo"
        os.makedirs(repo)

        def git(*a):
            subprocess.run(["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid"] + list(a),
                           check=True, capture_output=True)

        def ci(*extra, **env):
            return subprocess.run([sys.executable, BIN + "/vorwatch-ci", repo, "--out", self.tmp + "/out"] + list(extra),
                                  env=dict(self.env, **env), capture_output=True, text=True, timeout=600)

        git("init", "-q", "-b", "main")
        self.put("repo/readme.txt", "x\n")
        git("add", "-A")
        git("commit", "-qm", "base")
        git("checkout", "-qb", "pr")
        self.put("repo/.vorwatch/bin/leak.txt", "key = %s\n" % KEY)
        self.put("repo/conf.py", "key = '%s'\n" % KEY)
        git("add", "-A")
        git("commit", "-qm", "leak")
        pr = {"GITHUB_BASE_REF": "main"}
        subprocess.run(["git", "-C", repo, "update-ref", "refs/remotes/origin/main", "main"], check=True)
        self.assertEqual(ci(**pr).returncode, 1)
        with open(self.tmp + "/out/vorwatch-triage.json", encoding="utf-8") as f:
            found = json.load(f)["findings"]
        self.assertIn(".vorwatch/bin/leak.txt", [e["path"] for e in found])
        # the change now sets its own findings aside and baselines them
        self.assertEqual(ci("--write-baseline", repo + "/vorwatch-baseline.json").returncode, 1)
        self.put("repo/vorwatch-decisions.json", json.dumps([
            {"id": e["id"], "package": "", "state": "false_positive", "detail": "hidden by the change"} for e in found]))
        r = ci("--baseline", repo + "/vorwatch-baseline.json", **pr)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("is not on the base branch", r.stdout)


if __name__ == "__main__":
    unittest.main()
