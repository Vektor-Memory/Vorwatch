#!/usr/bin/env python3
"""More nothing-is-set-up answers, and RDAP for registries IANA does not list. Stand-ins only."""
import datetime
import os
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_domain as base
from test_domain import dom

NOTHING = {"gcs": ("c.storage.googleapis.com", b"<Error><Code>NoSuchBucket</Code></Error>"),
           "pan": ("live-x.pantheonsite.io", b"<title>404 - Unknown Site</title>"),
           "az": ("x.azurewebsites.net", b"<h2>404 Web Site not found.</h2>"),
           "oss": ("b.oss-cn-hangzhou.aliyuncs.com", b"<Error><Code>NoSuchBucket</Code></Error>")}


class Hosting(base.Base):
    def look(self, status, body):
        import http.server
        import threading

        class Site(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(status)
                self.end_headers()
                self.wfile.write(body[self.headers["Host"].split(".")[0]])

            def log_message(self, *a):
                pass

        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.server_close)
        self.addCleanup(s.shutdown)
        self.env["VORWATCH_WEB_SERVER"] = "127.0.0.1:%d" % s.server_port
        zone = {"mine.example": base.GOOD}
        for name, (target, _) in NOTHING.items():
            zone[name + ".mine.example"], zone[target] = {"CNAME": target}, {"A": ["192.0.2.4"]}
        self.dns(zone)
        self.env["VORWATCH_CT_KNOWN"] = " ".join(n for n in zone if n.endswith(".mine.example"))
        self.on("domain-dns", "domain-web")
        return self.cli()

    def test_nothing_set_up_is_reported(self):
        finds, _, errors, out = self.look(404, {k: v[1] for k, v in NOTHING.items()})
        self.assertEqual(sorted((f[3].split(".")[0], f[2]) for f in finds), [("az", "HIGH"), ("gcs", "HIGH"), ("oss", "HIGH"), ("pan", "HIGH")], out)
        self.assertEqual(errors, [], out)

    def test_a_working_site_is_quiet(self):
        for status, body in ((200, {k: v[1] for k, v in NOTHING.items()}), (404, dict.fromkeys(NOTHING, b"no such page"))):
            finds, _, errors, out = self.look(status, body)
            self.assertEqual((finds, errors), ([], []), out)


class Unlisted(base.Base):
    def check(self, doc):
        self.env["VORWATCH_DOMAINS"] = "mine.io"
        self.on("domain-rdap")
        asked, was, fetch = [], dict(os.environ), dom.fetch

        def answer(url, sent):
            asked.append(url)
            if url == dom.RDAP_LIST:
                return {"services": [[["com"], ["https://rdap.one.example/"]]]}
            if isinstance(doc, Exception):
                raise doc
            return doc

        os.environ.clear()
        os.environ.update(self.env)
        dom.fetch = answer
        try:
            run = dom.vwp.Run()
            dom.check_registration(run, ["mine.io"])
            return run, asked[1:]
        finally:
            dom.fetch = fetch
            os.environ.clear()
            os.environ.update(was)

    def test_end_date_over_rdap(self):
        day = datetime.datetime.now(datetime.timezone.utc).date() + datetime.timedelta(5)
        run, asked = self.check({"ldhName": "MINE.IO", "status": ["client transfer prohibited"],
                                 "events": [{"eventAction": "expiration", "eventDate": "%sT00:00:00Z" % day}]})
        self.assertEqual(asked, ["https://rdap.identitydigital.services/rdap/domain/mine.io"])
        self.assertEqual([f[1] for f in run.finds], ["HIGH"], run.finds)
        self.assertIn("ends on %s" % day, str(run.stats))

    def test_no_usable_answer_is_left_to_whois(self):
        for doc in (OSError("down"), ValueError("bad"), [1], {"ldhName": "other.io"}, {"ldhName": "mine.io"}):
            run, asked = self.check(doc)
            self.assertEqual((run.finds, len(asked)), ([], 1), doc)
            self.assertIn("domain-whois", str(vars(run)), doc)


if __name__ == "__main__":
    unittest.main()
