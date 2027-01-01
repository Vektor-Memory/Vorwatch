#!/usr/bin/env python3
"""The parity scoreboard's grading: a broken feature must not grade green. No network, no docker, no sudo.
Each live check is fed what a broken helper would print (a crash, a wrong place, empty versions, a flag on every file)."""
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import sys
import tempfile
import unittest
import urllib.error
import zipfile

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
_l = importlib.machinery.SourceFileLoader("sb", os.path.join(ROOT, "parity", "scoreboard.py"))
sb = importlib.util.module_from_spec(importlib.util.spec_from_loader("sb", _l))
_l.exec_module(sb)
CRASH = "Traceback (most recent call last):\n  File \"x\", line 1\nRuntimeError: broken\n"


class Fake:
    """stands in for `bash bin/vorwatch ...`; every other command runs for real"""

    def __init__(self, answer):
        self.answer, self.real = answer, sb.sh

    def __enter__(self):
        def sh(args, env=None, timeout=600, cwd=None, stdin=None, ok=None):
            if args[:2] == ["bash", sb.CLI]:
                rc, out = self.answer(list(map(str, args[2:])))
                if ok is not None and rc not in ok:
                    raise sb.Failed("ended with %d" % rc)
                return rc, out
            return self.real(args, env=env, timeout=timeout, cwd=cwd, stdin=stdin, ok=ok)
        sb.sh = sh
        return self

    def __exit__(self, *a):
        sb.sh = self.real


def grade(check, answer):
    with Fake(answer), contextlib.redirect_stdout(io.StringIO()):
        try:
            return "pass: " + check(sb.Box())
        except sb.Failed as e:
            return "fail: %s" % e


class LiveChecks(unittest.TestCase):
    def test_a_crash_is_never_a_find(self):
        for check in (sb.history_secrets, sb.custom_flows, sb.starter_rules, sb.packed_secrets, sb.go_binary):
            self.assertTrue(grade(check, lambda a: (1, CRASH)).startswith("fail"), check.__name__)

    def test_history_needs_the_planted_file(self):
        good = "SECRET\tcommit 3ff9ad14fa7e\tc.txt:1\tAWS access key (base64 encoded)\n1 found\n"
        self.assertTrue(grade(sb.history_secrets, lambda a: (1, good)).startswith("pass"))
        self.assertTrue(grade(sb.history_secrets, lambda a: (1, "1 found\n")).startswith("fail"))

    def test_flows_need_the_place_and_a_quiet_clean_side(self):
        def answer(found_clean):
            def a(args):
                folder = args[2]
                name = {"js": "a.js:3", "go": "a.go:4", "ruby": "a.rb:2", "php": "a.php:3"}[os.path.basename(folder).split("-")[0]]
                if folder.endswith("-clean") and not found_clean:
                    return 0, ""
                return 1, "FIND\tuserflow\t%s\tcommand\n" % name
            return a
        self.assertTrue(grade(sb.custom_flows, answer(False)).startswith("pass"))
        self.assertIn("no source was reported", grade(sb.custom_flows, answer(True)))
        self.assertTrue(grade(sb.custom_flows, lambda a: (1, "FIND\tuserflow\tother.js:9\tcommand\n")).startswith("fail"))

    def test_rules_need_the_planted_line_only(self):
        def answer(every):
            def a(args):
                if args[1] == "test":
                    return 0, "15 rule(s), 0 failed\n"
                folder = args[3]
                if folder.endswith("clean") and not every:
                    return 0, ""
                return 1 if every else 0, "FIND\tcode\tHIGH\t%s:2\tcertificate check is off [rule py-requests-unverified]\tw\tf\n" % \
                    os.path.join(folder, "a.py")
            return a
        self.assertTrue(grade(sb.starter_rules, answer(False)).startswith("pass"))
        self.assertTrue(grade(sb.starter_rules, answer(True)).startswith("fail"))
        self.assertTrue(grade(sb.starter_rules, lambda a: (0, "FIND\tcode\tHIGH\telsewhere.py:1\tx\tw\tf\n")).startswith("fail"))

    def test_go_modules_need_versions(self):
        exe = "/usr/libexec/docker/cli-plugins/docker-buildx"
        lines = lambda v: "".join("MOD\tGo\tgithub.com/m/p%d\t%s\t%s\n" % (i, v, exe) for i in range(20))
        self.assertTrue(grade(sb.go_binary, lambda a: (0, lines("v1.2.3"))).startswith("pass"))
        self.assertTrue(grade(sb.go_binary, lambda a: (0, lines("?"))).startswith("fail"))
        self.assertTrue(grade(sb.go_binary, lambda a: (0, "ERR\tsomething\n" * 20)).startswith("fail"))

    def test_packed_secrets_needs_the_reports(self):
        # the gate "fails" but writes no report naming the key: a broken scan, not a pass
        self.assertTrue(grade(sb.packed_secrets, lambda a: (1, "FAILED: 1 high finding(s)\n")).startswith("fail"))


class Grading(unittest.TestCase):
    def test_rows_are_sound(self):
        self.assertEqual(sb.check_rows(sb.ROWS), [])
        self.assertTrue(sb.check_rows([("X", "x", sb.G, "", [], None)]))
        self.assertTrue(sb.check_rows([("X", "x", sb.G, "", ["t"], None)] * 2))

    def test_skips_are_read(self):
        self.assertEqual(sb.skipped_in("ok a\nskipped: nothing\nFAILED: 0\n"), "")
        self.assertEqual(sb.skipped_in("ok a\nskipped: ssh-keygen\nFAILED: 0\n"), "ssh-keygen")
        self.assertEqual(sb.skipped_in("Ran 4 tests\n\nOK (skipped=1)\n"), "1 test(s)")
        self.assertEqual(sb.skipped_in("skip helmrender (needs Linux user namespaces)\n"), "helmrender (needs Linux user namespaces)")

    def test_a_skipped_part_keeps_a_row_off_green(self):
        with tempfile.TemporaryDirectory() as t:
            test = os.path.join(t, "test_x.py")
            with open(test, "w") as f:
                f.write("print('ok  a')\nprint('skipped: ssh-keygen')\n")
            rows, argv = sb.ROWS, sys.argv
            sb.ROWS, sys.argv = [("Z1", "z", sb.G, "", [test], None)], ["scoreboard.py", "--only", "Z1"]
            out = io.StringIO()
            try:
                with contextlib.redirect_stdout(out):
                    rc = sb.main()
            finally:
                sb.ROWS, sys.argv = rows, argv
            self.assertEqual(rc, 0)
            self.assertIn("| Z1 | z | partial | not run here:", out.getvalue())

    def run_row(self, live, best=sb.B):
        """(exit code, text) of a run with one row"""
        rows, argv = sb.ROWS, sys.argv
        sb.ROWS, sys.argv = [("Z1", "z", best, "more", [], live)], ["scoreboard.py", "--only", "Z1"]
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                return sb.main(), out.getvalue()
        finally:
            sb.ROWS, sys.argv = rows, argv

    def test_a_failed_live_check_fails_the_run(self):
        def crash(b):
            raise KeyError("x")
        for live in (lambda b: b.vw("nosuchcommand", ok=(1,)), lambda b: sb.need(False, "not found"), crash):
            rc, out = self.run_row(live)
            self.assertEqual(rc, 1, out)
            self.assertIn("| Z1 | z | partial | live check failed:", out)
        self.assertEqual(self.run_row(lambda b: "fine")[0], 0)

    def test_only_an_outage_of_the_cpan_list_is_excused(self):
        said = "ERR\t2 CPAN package(s) NOT checked: the advisory database could not be used (%s)"
        for why, down in (("HTTPError: HTTP Error 429: Too Many Requests", True), ("HTTPError: HTTP Error 503: x", True), ("URLError: timed out", True),
                          ("HTTPError: HTTP Error 404: Not Found", False), ("ValueError: the answer was larger than 8 MB", False)):
            self.assertEqual(bool(sb.CPAN_DOWN.search(said % why)), down, why)

    def test_marketplace_listing(self):
        """the same files pass; another file, no listing and an outage make the row basic and never break the run"""
        def package(change=""):
            out = io.BytesIO()
            with zipfile.ZipFile(out, "w") as z:
                for name in os.listdir(os.path.join(ROOT, "vscode")):
                    with open(os.path.join(ROOT, "vscode", name), "rb") as f:
                        z.writestr("extension/" + {"LICENSE": "LICENSE.txt"}.get(name, name), f.read() + (b"x" if name == change else b""))
            return out.getvalue()

        def listing(extensions):
            return json.dumps({"results": [{"extensions": extensions}]}).encode()
        one = [{"flags": "validated, public", "versions": [{"version": "9.9", "files": [
            {"assetType": "Microsoft.VisualStudio.Services.VSIXPackage", "source": "https://x.gallerycdn.vsassets.io/p"}]}]}]
        real = sb.web
        try:
            for extensions, vsix, want in ((one, package(), None), (one, package("extension.js"), "extension.js"), ([], b"", "not listed"), (one, b"no zip", "could not be read")):
                sb.web = lambda url, body=None: listing(extensions) if body else vsix
                if want is None:
                    self.assertIn("9.9 is public", sb.marketplace_copy())
                else:
                    with self.assertRaisesRegex(sb.Narrow, want):
                        sb.marketplace_copy()
        finally:
            sb.web = real
        opened, slept = sb.urllib.request.urlopen, sb.time.sleep

        def down(*a, **k):
            raise urllib.error.URLError("no network")
        try:
            sb.urllib.request.urlopen, sb.time.sleep = down, lambda s: None
            rc, out = self.run_row(lambda b: sb.marketplace_copy())
        finally:
            sb.urllib.request.urlopen, sb.time.sleep = opened, slept
        self.assertEqual(rc, 0, out)
        self.assertIn("gave no answer in this run (URLError)", out)
        self.assertIn("| Z1 | z | basic |", out)

    def test_every_command_a_check_runs_exists(self):
        with open(os.path.join(ROOT, "parity", "scoreboard.py"), encoding="utf-8") as f:
            used = set(re.findall(r'\.vw\("([a-z-]+)"', f.read()))
        with open(sb.CLI, encoding="utf-8") as f:
            known = {n for names in re.findall(r"(?m)^  ([a-z|-]+)\) ", f.read()) for n in names.split("|")}
        self.assertGreater(len(used), 8)
        self.assertEqual(sorted(used - known), [])

    def test_live_run_claims_have_a_record(self):
        """a row that says it was run live names the date of a saved record; CI does not repeat those runs"""
        import json
        with open(os.path.join(ROOT, "parity", "records", "live-runs.json"), encoding="utf-8") as f:
            saved = json.load(f)["rows"]
        notes = {r[0]: r[3] for r in sb.ROWS}
        for row in ("G19", "G21", "G25", "10", "18", "23", "24"):
            self.assertIn(saved[row]["date"] + " (parity/records)", notes[row], row)
            self.assertTrue(saved[row]["seen"] and saved[row]["limits"], row)
        # the note says both arrived only if the owner said so for that run; otherwise it says it was not confirmed
        confirmed = "the owner confirmed on %s that both arrived" % saved["10"]["date"] in saved["10"]["seen"]
        self.assertEqual("that they arrived was not confirmed" in notes["10"], not confirmed, notes["10"])

    def test_unknown_only_is_refused(self):
        argv = sys.argv
        sys.argv = ["scoreboard.py", "--only", "NOPE"]
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(sb.main(), 1)
        finally:
            sys.argv = argv


if __name__ == "__main__":
    unittest.main()
