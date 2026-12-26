#!/usr/bin/env python3
"""a pull request that tries to pass the CI gate by marking or placing its own code so the code rules leave it out"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")
GEN = "@gen" + "erated"
IG = "vorwatch" + ":ignore"
CODE = ("import subprocess\nfrom flask import request\ndef f():\n"
        "    subprocess.call(request.args.get(\"c\"), shell=True)%s\n")
CI_VARS = ("GITHUB_BASE_REF", "GITHUB_EVENT_NAME", "GITHUB_EVENT_PATH", "GITHUB_REF_NAME", "GITHUB_REF_TYPE",
           "VORWATCH_BASE_BRANCH", "VORWATCH_IGNORE_COMMENTS", "VORWATCH_DIR", "CI_COMMIT_BRANCH", "CI_DEFAULT_BRANCH",
           "CI_MERGE_REQUEST_DIFF_BASE_SHA", "CI_MERGE_REQUEST_TARGET_BRANCH_SHA", "CI_MERGE_REQUEST_TARGET_BRANCH_NAME")


def git(d, *args):
    subprocess.run(["git", "-C", d, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
                   + list(args), check=True, capture_output=True)


def repo(d, base, change):
    """main holds base, branch pr holds change; origin/main is the base ref a pull request job compares with"""
    git(d, "init", "-q", "-b", "main")
    for files in (base, change):
        for name, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(d, name)) or d, exist_ok=True)
            with open(os.path.join(d, name), "w") as f:
                f.write(text)
        git(d, "add", "-A")
        git(d, "commit", "-qm", "c", "--allow-empty")
        if files is base:
            git(d, "update-ref", "refs/remotes/origin/main", "main")
            git(d, "checkout", "-qb", "pr")


def ci(d, env, *args):
    clean = {k: v for k, v in os.environ.items() if k not in CI_VARS}
    out = os.path.join(d, "..", "out")
    r = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), d, "--out", out] + list(args),
                       capture_output=True, text=True, timeout=300, env=dict(clean, **env), cwd=d)
    with open(os.path.join(out, "vorwatch-triage.json")) as f:
        triage = json.load(f)
    with open(os.path.join(out, "vorwatch.sarif")) as f:
        sarif = json.load(f)
    return r.returncode, r.stdout, triage, sarif


PR = {"GITHUB_BASE_REF": "main", "GITHUB_EVENT_NAME": "pull_request"}


class PullRequestHide(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = os.path.join(self.tmp.name, "repo")
        os.mkdir(self.d)

    def tearDown(self):
        self.tmp.cleanup()

    def test_a_generated_comment_added_by_the_change_is_not_trusted(self):
        repo(self.d, {"app/ok.py": "x = 1\n"}, {"app/srv.py": "# %s\n" % GEN + CODE % ""})
        code, out, _, _ = ci(self.d, PR)
        self.assertEqual(1, code, out)
        self.assertIn("app/srv.py:5", out)

    def test_a_generated_comment_already_on_the_base_is_kept_and_listed(self):
        repo(self.d, {"app/g.py": "# %s\nx = 1\n" % GEN}, {"app/g.py": "# %s\n" % GEN + CODE % ""})
        code, out, triage, _ = ci(self.d, PR)
        self.assertEqual(0, code, out)
        self.assertIn("not read by the code rules: app/g.py (generated", out)
        self.assertTrue(any(l.startswith("app/g.py") for l in triage["changed_not_read_by_code_rules"]))

    def test_code_moved_into_a_test_or_vendored_folder_is_named(self):
        repo(self.d, {"app/ok.py": "x = 1\n"}, {"app/tests/srv.py": CODE % "", "third_party/x.py": CODE % "",
                                                "app/srv_generated.py": CODE % ""})
        code, out, triage, _ = ci(self.d, PR)
        for rel in ("app/tests/srv.py", "third_party/x.py", "app/srv_generated.py"):
            self.assertIn("not read by the code rules: " + rel, out)
            self.assertTrue(any(l.startswith(rel) for l in triage["changed_not_read_by_code_rules"]), rel)

    def test_changed_on_a_side_branch_push_compares_with_the_default_branch(self):
        repo(self.d, {"app/ok.py": "x = 1\n"}, {"app/srv.py": CODE % ""})
        for env in ({"GITHUB_EVENT_NAME": "push", "GITHUB_REF_NAME": "pr", "GITHUB_REF_TYPE": "branch", "VORWATCH_BASE_BRANCH": "main"},
                    {"CI_COMMIT_BRANCH": "pr", "CI_DEFAULT_BRANCH": "main"}, {}):
            code, out, _, _ = ci(self.d, env, "--changed")
            self.assertEqual(1, code, (env, out))
            self.assertIn("only changed files were scanned (1)", out)

    def test_merge_queue_and_event_file_count_as_a_change(self):
        repo(self.d, {"app/ok.py": "x = 1\n"}, {"app/srv.py": CODE % ("  # %s reviewed" % IG)})
        event = os.path.join(self.tmp.name, "event.json")
        with open(event, "w") as f:
            json.dump({"merge_group": {"base_ref": "refs/heads/main"}, "repository": {"default_branch": "main"}}, f)
        for env in ({"GITHUB_EVENT_NAME": "merge_group"}, {"GITHUB_EVENT_NAME": "push", "GITHUB_REF_NAME": "pr", "GITHUB_REF_TYPE": "branch"}):
            code, out, _, _ = ci(self.d, dict(env, GITHUB_EVENT_PATH=event, VORWATCH_IGNORE_COMMENTS="true"))
            self.assertEqual(1, code, (env, out))
            self.assertIn("comments were not used", out)

    def test_every_honoured_comment_is_in_the_reports_and_the_sarif(self):
        repo(self.d, {"app/s%02d.py" % i: CODE % ("  # %s reviewed %d" % (IG, i)) for i in range(55)}, {})
        code, out, triage, sarif = ci(self.d, {"VORWATCH_IGNORE_COMMENTS": "true", "GITHUB_EVENT_NAME": "push",
                                               "GITHUB_REF_NAME": "main", "VORWATCH_BASE_BRANCH": "main"})
        self.assertEqual(0, code, out)
        self.assertEqual(55, len([l for l in triage["ignored_by_comment"] if l.startswith("ignored: ")]))
        suppressed = [r for r in sarif["runs"][0]["results"] if r.get("suppressions")]
        self.assertEqual(55, len(suppressed))
        self.assertTrue(suppressed[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith("app/"))
        self.assertIn("more line(s) about vorwatch:ignore comments", out)


if __name__ == "__main__":
    unittest.main()
