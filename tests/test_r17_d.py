#!/usr/bin/env python3
"""round 17 part d: live parity rows 10, 18, 23, G19. Saved records that do not hold up, helpers and uncommitted edits
the stale check missed, root in a container, duplicate tickets, write-capable Cloudflare tokens and delivery ids.
Synthetic data and 127.0.0.1 only; nothing is sent anywhere."""
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")


def load(path, name):
    loader = importlib.machinery.SourceFileLoader(name, path)
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(module)
    return module


def git(cwd, *args):
    return subprocess.run(["git", "-C", cwd, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false"]
                          + list(args), capture_output=True, text=True, timeout=600,
                          # commits made here are dated like the saved runs, so the date checks do not depend on today
                          env=dict(os.environ, GIT_COMMITTER_DATE="2026-12-27T12:00:00+0000", GIT_AUTHOR_DATE="2026-12-27T12:00:00+0000"))


@unittest.skipUnless(shutil.which("git") and os.path.isdir(os.path.join(ROOT, ".git")), "needs git history")
class Records(unittest.TestCase):
    """a clone, so records and code can be changed and committed without touching the work tree"""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="vw-r17d-")
        cls.repo = os.path.join(cls.tmp, "r")
        # --shared borrows the objects instead of copying them: copying from a slow disk (WSL /mnt/c) while the whole
        # suite runs can outlast the time limit. Commits made here still land in the clone only.
        r = git(ROOT, "clone", "-q", "--shared", ROOT, cls.repo)
        if r.returncode:
            raise unittest.SkipTest("could not clone: " + r.stderr[-200:])
        # the clone gets this work tree's uncommitted changes, so the code under test is the one here
        diff = git(ROOT, "diff", "--binary", "HEAD").stdout
        if diff:
            subprocess.run(["git", "-C", cls.repo, "apply"], input=diff, text=True, check=True, timeout=120)
            git(cls.repo, "commit", "-qam", "work tree")
        else:
            # a commit dated like the saved runs, so the record date check does not depend on when HEAD was made
            git(cls.repo, "commit", "-q", "--allow-empty", "-m", "dated like the records")
        cls.head = git(cls.repo, "rev-parse", "--short", "HEAD").stdout.strip()
        if git(ROOT, "rev-parse", "--is-shallow-repository").stdout.strip() == "true":
            # a CI checkout of depth 1 holds none of the commits the saved records name
            shutil.rmtree(cls.tmp, ignore_errors=True)
            raise unittest.SkipTest("shallow clone: the saved records' commits are not here (fetch-depth: 0 runs these)")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        git(self.repo, "reset", "-q", "--hard", self.head)
        self.sb = load(os.path.join(self.repo, "parity", "scoreboard.py"), "sb_r17d")

    def records(self, change):
        path = os.path.join(self.repo, "parity", "records", "live-runs.json")
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        change(data["rows"])
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f)

    def current(self, *rows):
        def change(r):
            for rid in rows:
                r[rid]["code"] = self.head
                r[rid]["evidence"] = [{"kind": "message-id", "value": "made-up-id-0001"}]
        self.records(change)

    def check(self, rid):
        return self.sb.live_saved(rid)(None)

    def test_helpers_are_compared(self):
        files = self.sb.live_files("G19")
        for f in ("bin/vorwatch-attackpath", "bin/vorwatch-context", "bin/vorwatch-pcommon"):
            self.assertIn(f, files)
        self.assertIn("bin/vorwatch-cloudposture", self.sb.live_files("18"))
        self.assertIn("bin/vorwatch-cloud", self.sb.live_files("23"))

    def test_a_current_record_matches_and_drops_the_stale_words(self):
        self.current("G19")
        self.assertIn("still matches the code", self.check("G19"))

    def test_a_changed_helper_or_an_uncommitted_edit_is_stale(self):
        self.current("G19")
        git(self.repo, "commit", "-qam", "records")
        with open(os.path.join(self.repo, "bin", "vorwatch-context"), "a") as f:
            f.write("\n# changed\n")
        with self.assertRaisesRegex(self.sb.Narrow, "vorwatch-context changed"):
            self.check("G19")
        git(self.repo, "checkout", "-q", "--", "bin")
        with open(os.path.join(self.repo, "bin", "vorwatch-attackpath"), "a") as f:
            f.write("\n# not committed\n")
        with self.assertRaisesRegex(self.sb.Narrow, "vorwatch-attackpath changed"):
            self.check("G19")

    def test_a_missing_or_forged_record_is_unsupported(self):
        self.records(lambda r: r.pop("G19"))
        with self.assertRaisesRegex(self.sb.Unsupported, "no saved record"):
            self.check("G19")
        self.setUp()
        self.current("18")
        self.records(lambda r: r["18"].update(code="0000000 " + self.head))
        with self.assertRaisesRegex(self.sb.Unsupported, "not in this repository"):
            self.check("18")

    def test_a_future_or_too_early_date_is_unsupported(self):
        self.current("G19")
        rows = [list(r) for r in self.sb.ROWS]
        for r in rows:
            if r[0] == "G19":
                r[3] = re.sub(r"\d{4}-\d\d-\d\d \(parity/records\)", "2099-01-01 (parity/records)", r[3])
        self.sb.ROWS = [tuple(r) for r in rows]
        self.records(lambda r: r["G19"].update(date="2099-01-01"))
        with self.assertRaisesRegex(self.sb.Unsupported, "in the future"):
            self.check("G19")
        for r in rows:
            if r[0] == "G19":
                r[3] = r[3].replace("2099-01-01 (parity/records)", "2001-01-01 (parity/records)")
        self.sb.ROWS = [tuple(r) for r in rows]
        self.records(lambda r: r["G19"].update(date="2001-01-01"))
        with self.assertRaisesRegex(self.sb.Unsupported, "before its commit"):
            self.check("G19")

    def test_someones_word_is_not_evidence(self):
        self.current("10")
        for bad in ("trust me", ["the owner said so"], [{"kind": "owner", "value": "confirmed"}], [{"kind": "message-id", "value": ""}]):
            self.records(lambda r: r["10"].update(evidence=bad))
            with self.assertRaisesRegex(self.sb.Unsupported, "no evidence"):
                self.check("10")
        self.records(lambda r: r["10"].update(evidence=[{"kind": "delivery-log", "value": "2026-12-27T01:02:03Z email id x1y2z3"}]))
        self.assertIn("still matches", self.check("10"))

    def test_a_commit_off_this_branch_is_unsupported(self):
        git(self.repo, "checkout", "-q", "-b", "side")
        with open(os.path.join(self.repo, "README.md"), "a") as f:
            f.write("\nside\n")
        git(self.repo, "commit", "-qam", "side")
        side = git(self.repo, "rev-parse", "--short", "HEAD").stdout.strip()
        git(self.repo, "checkout", "-q", self.head)
        self.records(lambda r: r["G19"].update(code=side))
        with self.assertRaisesRegex(self.sb.Unsupported, "not part of this branch"):
            self.check("G19")

    def test_grades(self):
        """a record that does not hold up is partial; stale code is basic; a basic row never ranks above basic"""
        sb = self.sb

        def row(live, best):
            rows, argv = sb.ROWS, sys.argv
            sb.ROWS, sys.argv = [("Z1", "z", best, sb.STALE + "more", [], live)], ["scoreboard.py", "--only", "Z1"]
            out = io.StringIO()
            try:
                with contextlib.redirect_stdout(out):
                    return sb.main(), out.getvalue()
            finally:
                sb.ROWS, sys.argv = rows, argv

        def unsupported(b):
            raise sb.Unsupported("forged")

        def stale(b):
            raise sb.Narrow("changed")
        rc, out = row(unsupported, sb.G)
        self.assertEqual(rc, 0, out)
        self.assertIn("| Z1 | z | partial | the live claim has no record under it: forged |", out)
        self.assertIn("| Z1 | z | basic | changed |", row(stale, sb.G)[1])
        self.assertIn("| Z1 | z | partial | changed |", row(stale, sb.P)[1])
        out = row(lambda b: "saved live run of x on y still matches the code", sb.B)[1]
        self.assertIn("| Z1 | z | basic | more; saved live run", out)

    def test_the_stand_in_runs_even_when_the_record_is_stale(self):
        ran = []
        with open(os.path.join(self.repo, "bin", "vorwatch-cloudapi"), "a") as f:
            f.write("\n# changed since the run\n")
        with self.assertRaises(self.sb.Narrow):
            self.sb.live_saved("18", lambda b: ran.append(1) or "stand-in")(None)
        self.assertEqual(ran, [1])


class Containers(unittest.TestCase):
    """root in another process namespace (a container) is not root on this server"""

    def setUp(self):
        self.ap = load(os.path.join(BIN, "vorwatch-attackpath"), "ap_r17d")
        self.folder = tempfile.mkdtemp(prefix="vw-r17d-app-")

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def fake_proc(self, ns):
        real = self.ap.os
        folder = self.folder

        class Shim:
            def __getattr__(self, name):
                return getattr(real, name)

            @staticmethod
            def listdir(p):
                return ["4242"] if p == "/proc" else real.listdir(p)

            @staticmethod
            def readlink(p):
                return {"/proc/self/ns/pid": "pid:[1]", "/proc/4242/ns/pid": ns, "/proc/4242/cwd": folder}.get(p) or real.readlink(p)

            @staticmethod
            def stat(p):
                if p == "/proc/4242":
                    return os.stat_result((0,) * 10)
                return real.stat(p)
        shim = Shim()
        shim.path = real.path
        return shim

    def runs_as_root(self, ns):
        real = self.ap.os
        self.ap.os = self.fake_proc(ns)
        try:
            run = self.ap.vwp.Run()
            run.sys_root = ""
            return self.ap.runs_as_root(run, os.path.realpath(self.folder))
        finally:
            self.ap.os = real

    def test_root_in_a_container(self):
        if not os.path.isdir("/proc"):
            self.skipTest("no /proc")
        self.assertTrue(self.runs_as_root("pid:[1]"))
        self.assertFalse(self.runs_as_root("pid:[2]"))


class Tickets(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="vw-r17d-t-")
        os.environ["VORWATCH_DIR"] = self.tmp
        os.environ["VORWATCH_CLOUD_LEDGER"] = os.path.join(self.tmp, "outbound.jsonl")
        self.nm = load(os.path.join(BIN, "vorwatch-notify-more"), "nm_r17d")

    def tearDown(self):
        os.environ.pop("VORWATCH_CLOUD_LEDGER", None)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_counts_and_times_do_not_make_a_new_ticket(self):
        f = lambda t: self.nm.fingerprint("web1", t)
        self.assertEqual(f("High request volume from 198.51.100.7: 537 requests"), f("High request volume from 198.51.100.7: 611 requests"))
        self.assertEqual(f("CERT-WATCH: a expires in 5 day(s) at 10:11"), f("CERT-WATCH: a expires in 4 day(s) at 10:12"))
        for a, b in (("from 198.51.100.7: 5 requests", "from 198.51.100.8: 5 requests"), ("open on port 6379", "open on port 6380"),
                     ("CVE-2023-4863 in libwebp 1.2.4", "CVE-2023-4864 in libwebp 1.2.4"), ("libwebp 1.2.4", "libwebp 1.2.5"),
                     ("2001:db8::1 hit", "2001:db8::2 hit")):
            self.assertNotEqual(f(a), f(b), a)

    def run_tickets(self, alerts, tracker):
        made = []

        def find(label):
            return tracker.get(label)

        def create(label, title, text):
            made.append(label)
            tracker[label] = str(len(tracker) + 1)
            return tracker[label]
        self.nm.tickets("github-issues", "web1", alerts, find, create, False)
        return made

    def test_three_runs_one_ticket(self):
        tracker, made = {}, []
        for n in (537, 574, 611):
            line = "CRITICAL High request volume from 198.51.100.7: %d requests" % n
            made += self.run_tickets([(line, line)], tracker)
        self.assertEqual(len(made), 1)

    def test_a_ticket_under_the_older_label_is_found(self):
        line = "CRITICAL High request volume from 198.51.100.7: 537 requests"
        tracker = {self.nm.fingerprint("web1", line, legacy=True): "7"}
        self.assertEqual(self.run_tickets([(line, line)], tracker), [])
        state = self.nm.filed()
        self.assertEqual(state.get("github-issues:" + self.nm.fingerprint("web1", line)), "7")


class Cloudflare(unittest.TestCase):
    def setUp(self):
        self.vc = load(os.path.join(BIN, "vorwatch-cloud"), "vc_r17d")
        self.calls = []

    def fake(self, rights):
        def call(service, url, sent, headers=None, body=None, **k):
            self.calls.append((url, body, k.get("method")))
            path = url.split("/client/v4/", 1)[1]
            if path == "user/tokens/verify":
                return {"success": True, "result": {"id": "t1"}}
            if path == "user/tokens/t1":
                if rights is None:
                    raise self.vc.urllib.error.HTTPError(url, 403, "no", {}, None)
                return {"success": True, "result": {"policies": [{"permission_groups": [{"name": n} for n in rights]}]}}
            if "settings/" in path:
                return {"success": True, "result": {"value": {
                    "ssl": "strict", "min_tls_version": "1.2", "always_use_https": "on", "tls_1_3": "on",
                    "automatic_https_rewrites": "on", "browser_check": "on", "security_level": "medium", "development_mode": "off",
                    "security_header": {"strict_transport_security": {"enabled": True, "max_age": 31536000}}}[path.rsplit("/", 1)[1]]}}
            if "rulesets" in path:
                return {"success": True, "result": {"rules": [{"enabled": True, "action": "execute" if "managed" in path else "block"}]}}
            if path.endswith(("/dnssec", "/universal/settings", "/bot_management")):
                return {"success": True, "result": {"status": "active", "enabled": True, "fight_mode": True}}
            return {"success": True, "result": [{"type": "CAA", "name": "example.invalid"}]}
        return call

    def judge(self, rights):
        class Run:
            def __init__(s):
                s.finds, s.errs, s.stats = [], [], []

            def find(s, *a):
                s.finds.append(a)

            def err(s, *a):
                s.errs.append(a)
        run = Run()
        self.vc.call = self.fake(rights)
        env = dict(VORWATCH_CF_API_TOKEN="cf-made-up", VORWATCH_CF_ZONE_ID="abc123", VORWATCH_CF_API_BASE="http://127.0.0.1:9/client/v4")
        old = {k: os.environ.get(k) for k in env}
        os.environ.update(env)
        try:
            self.vc.check_cloudflare(run)
        finally:
            for k, v in old.items():
                os.environ.pop(k) if v is None else os.environ.__setitem__(k, v)
        return run

    def test_a_token_that_can_write_is_named(self):
        run = self.judge(["Zone Read", "Zone Settings Write", "DNS Edit"])
        self.assertEqual([(f[1], f[2]) for f in run.finds], [("MEDIUM", "cloudflare token")])
        self.assertIn("DNS Edit", run.finds[0][3])
        self.assertTrue(all(b is None and m is None for _, b, m in self.calls), "only reads are sent")

    def test_a_read_only_token_and_an_unreadable_one(self):
        self.assertEqual(self.judge(["Zone Read", "DNS Read"]).finds, [])
        run = self.judge(None)
        self.assertEqual((run.finds, run.errs), ([], []))
        self.assertTrue(any("was not checked" in s for s in run.stats))


class Deliveries(unittest.TestCase):
    def test_the_message_id_is_kept_and_nothing_else(self):
        with tempfile.TemporaryDirectory() as d:
            old = os.environ.get("VORWATCH_CLOUD_LEDGER")
            os.environ["VORWATCH_CLOUD_LEDGER"] = os.path.join(d, "outbound.jsonl")
            try:
                vc = load(os.path.join(BIN, "vorwatch-cloud"), "vc2_r17d")
                hook = "https://hooks.slack.invalid/services/T0/B0/madeupsecretpath"
                self.assertEqual(vc.delivered("email", "https://api.resend.invalid/emails", b'{"id": "4ef9a417-02e9-4d39-ad75-9611e0fcc33c"}'),
                                 "4ef9a417-02e9-4d39-ad75-9611e0fcc33c")
                self.assertEqual(vc.delivered("slack", hook, b"ok"), "accepted")
                self.assertEqual(vc.delivered("telegram", "http://127.0.0.1:1/bot1:x/sendMessage", b'{"ok":true,"result":{"message_id":42}}'), "42")
                self.assertEqual(vc.delivered("x", "http://127.0.0.1:1/", b'{"id": "<script>"}'), "accepted")
                with open(os.path.join(d, "deliveries.jsonl"), encoding="utf-8") as f:
                    text = f.read()
                self.assertEqual(len(text.splitlines()), 4)
                self.assertNotIn("madeupsecretpath", text)
                self.assertNotIn("bot1", text)
                if os.name != "nt":   # Windows has no owner-only mode bits
                    self.assertEqual(oct(os.stat(os.path.join(d, "deliveries.jsonl")).st_mode & 0o777), "0o600")
            finally:
                os.environ.pop("VORWATCH_CLOUD_LEDGER") if old is None else os.environ.__setitem__("VORWATCH_CLOUD_LEDGER", old)


if __name__ == "__main__":
    unittest.main()
