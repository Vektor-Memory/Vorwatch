"""round 18: status folding keeps different reasons apart and counts every line; rows whose saved live run is stale
are not written green. No network, no docker, no sudo."""
import importlib.machinery
import importlib.util
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin", "vorwatch")
BASH = shutil.which("bash")   # by full path: on Windows a bare "bash" starts WSL, which cannot read these paths


def run(d, cmd, **extra):
    env = dict(os.environ, VORWATCH_DIR=d, VORWATCH_OFFLINE="true", **extra)
    return subprocess.run([BASH, BIN, cmd], env=env, capture_output=True, text=True, timeout=120).stdout


def fold(lines):
    with open(BIN, encoding="utf-8") as f:
        text = f.read()
    body = text[text.index("_fold_unread() {"):]
    body = body[:body.index("\n}\n") + 3]
    return subprocess.run([BASH, "-c", body + "_fold_unread"], input="".join(l + "\n" for l in lines),
                          capture_output=True, text=True, timeout=30).stdout.splitlines()


class Fold(unittest.TestCase):
    def test_other_reason_is_not_folded(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "libs-error-state.txt"), "w") as f:
            f.write("".join("could not read /srv/fixtures/t%d/package.json: JSONDecodeError\n" % i for i in range(4)))
            f.write("could not read /var/www/shop/composer.lock: PermissionError\n")
        out = run(d, "status")
        self.assertIn("composer.lock: PermissionError", out)
        self.assertIn("and 3 more like it", out)

    def test_errno_kinds_stay_apart_paths_and_numbers_fold(self):
        out = fold(["libraries: could not read /a/p.json: [Errno 13] Permission denied: '/a/p.json'",
                    "libraries: could not read /b/p.json: [Errno 13] Permission denied: '/b/p.json'",
                    "libraries: could not read /c/p.json: [Errno 2] No such file or directory: '/c/p.json'",
                    "OS packages: could not read /c/p.json: [Errno 2] No such file or directory: '/c/p.json'",
                    "plain line without the words"])
        self.assertEqual(len(out), 4, out)
        self.assertIn("(and 1 more like it", out[0])
        self.assertNotIn("more like it", out[1] + out[2] + out[3])

    def test_in_all_counts_folded_lines(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "libs-error-state.txt"), "w") as f:
            f.write("".join("could not read /srv/a%d/package.json: JSONDecodeError\n" % i for i in range(30)))
        with open(os.path.join(d, "software-error-state.txt"), "w") as f:
            f.write("".join("eol%d failed\n" % i for i in range(4)))
        out = run(d, "status", VORWATCH_STATUS_GAPS="2")
        m = re.search(r"(\d+) more not checked \((\d+) in all\)", out)
        self.assertTrue(m, out)
        self.assertGreaterEqual(int(m.group(2)), 34, out)   # 30 unreadable files and 4 end-of-life errors at least
        report = run(d, "report")
        self.assertTrue(all("/srv/a%d/" % i in report for i in range(30)))


class StaleRows(unittest.TestCase):
    def test_no_green_row_rests_on_a_stale_saved_run(self):
        """a row written green whose saved live run no longer matches the code would show green in docs/PARITY.md
        while every scoreboard run grades it basic"""
        _l = importlib.machinery.SourceFileLoader("sb18", os.path.join(ROOT, "parity", "scoreboard.py"))
        sb = importlib.util.module_from_spec(importlib.util.spec_from_loader("sb18", _l))
        _l.exec_module(sb)
        if sb.git_out("rev-parse", "--git-dir")[0]:
            self.skipTest("no git history")
        with open(os.path.join(ROOT, "parity", "records", "live-runs.json"), encoding="utf-8") as f:
            rec = json.load(f)["rows"]
        best = {r[0]: r[2] for r in sb.ROWS}
        for rid in sb.LIVE_FILES:
            if best.get(rid) != sb.G:
                continue
            files = sb.live_files(rid)
            for c in re.findall(r"\b[0-9a-f]{7,40}\b", str(rec[rid].get("code", ""))):
                out = sb.git_out("diff", "--numstat", c, "--", *files)[1]
                changed = [l.split("\t")[2] for l in out.splitlines() if l.split("\t")[:2] != ["0", "0"]]
                self.assertEqual(changed, [], "%s is written green but its saved run on %s is stale" % (rid, c))


if __name__ == "__main__":
    unittest.main()
