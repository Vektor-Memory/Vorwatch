"""python3 tests/test_r45_cloudflare.py - Cloudflare posture: unreadable is "not checked", DNS pages, live script. Stand-ins only."""
import contextlib
import importlib.util
import io
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("cloudflare_live", os.path.join(HERE, "..", "parity", "cloudflare_live.py"))
live = importlib.util.module_from_spec(spec)
spec.loader.exec_module(live)


class Cloudflare(unittest.TestCase):
    def setUp(self):
        self.vc = live.load()
        self.env = mock.patch.dict(os.environ, {"VORWATCH_CF_API_TOKEN": "made-up-token", "VORWATCH_CF_ZONE_ID": "abc123",
                                                "VORWATCH_CF_API_BASE": ""})
        self.env.start()
        self.addCleanup(self.env.stop)

    def judge(self, answer):
        self.urls = []

        def call(service, url, sent, headers=None, body=None, **more):
            self.urls.append(url)
            return answer(url.split("/client/v4/", 1)[1])

        self.vc.call = call
        run = live.Run()
        self.vc.check_cloudflare(run)
        return run

    def test_refused_reads_are_not_checked_and_never_clean(self):
        def refuse(path):
            raise self.vc.urllib.error.HTTPError(path, 403, "no", {}, None)

        run = self.judge(refuse)
        self.assertEqual(run.finds, [])
        self.assertEqual(len(run.errors), 16)
        self.assertTrue(all("not checked" in e for e in run.errors), run.errors)

    def test_empty_answers_are_not_checked(self):
        run = self.judge(lambda path: {"success": True, "result": None})
        self.assertEqual(run.finds, [])
        self.assertEqual(len(run.errors), 16)

    def test_every_dns_page_is_read_and_records_judged(self):
        def answer(path):
            if "dns_records" not in path:
                return {"success": False}
            last = path.endswith("page=2")
            rows = [{"type": "CAA", "name": "example.invalid"}] if last else [
                {"type": "A", "name": "*.example.invalid", "proxiable": True, "proxied": True, "content": "192.0.2.1"},
                {"type": "A", "name": "in.example.invalid", "proxiable": False, "content": "10.0.0.5"}]
            return {"success": True, "result": rows, "result_info": {"total_pages": 2}}

        run = self.judge(answer)
        self.assertEqual(len([u for u in self.urls if "dns_records" in u]), 2)
        self.assertEqual(sorted(f.split(": ", 1)[1] for f in run.finds),
                         ["public DNS record holds a private address", "wildcard DNS record"])

    def test_skip_all_and_log_only_rules(self):
        def answer(path):
            if "firewall_custom" in path:
                return {"success": True, "result": {"rules": [{"action": "skip", "expression": "(true)"}, {"action": "log"}]}}
            return {"success": False}

        finds = "\n".join(self.judge(answer).finds)
        self.assertIn("skips protection for all traffic", finds)
        self.assertIn("no custom firewall rule is on", finds)

    def test_live_script_needs_a_token_and_only_reads(self):
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"VORWATCH_CF_API_TOKEN": ""}), contextlib.redirect_stdout(out):
            self.assertEqual(live.main(), 2)
        seen = []

        def call(service, url, sent, headers=None, body=None, **more):
            seen.append((body, more.get("method")))
            raise ValueError("stand-in")

        self.vc.call = call
        with mock.patch.object(live, "load", lambda: self.vc), contextlib.redirect_stdout(out):
            self.assertEqual(live.main(), 1)
        self.assertEqual(set(seen), {(None, None)})
        self.assertNotIn("made-up-token", out.getvalue())


if __name__ == "__main__":
    unittest.main()
