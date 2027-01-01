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
           "oss": ("b.oss-cn-hangzhou.aliyuncs.com", b"<Error><Code>NoSuchBucket</Code></Error>"),
           "ver": ("cname.vercel-dns.com", b"The deployment could not be found.\n\nDEPLOYMENT_NOT_FOUND\n"),
           "ver2": ("d1d4fc829fe7bc7c.vercel-dns-017.com", b"DEPLOYMENT_NOT_FOUND"),
           "pan2": ("live-y.pantheonsite.io", b"<title>404 - Unknown site</title>"),
           "az2": ("y.azurewebsites.net", b"<title>Error 404 - Web app not found.</title>")}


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
        self.assertEqual(sorted((f[3].split(".")[0], f[2]) for f in finds), sorted((n, "HIGH") for n in NOTHING), out)
        self.assertEqual(errors, [], out)

    def test_a_working_site_is_quiet(self):
        for status, body in ((200, {k: v[1] for k, v in NOTHING.items()}), (404, dict.fromkeys(NOTHING, b"no such page"))):
            finds, _, errors, out = self.look(status, body)
            self.assertEqual((finds, errors), ([], []), out)


class Whois(unittest.TestCase):
    def test_registry_forms(self):
        for tld, lines in (("fi", "domain.............: a.fi\nexpires............: 2.3.2027 14:08:22"),
                           ("rs", "Domain name: a.rs\nExpiration date: 02.03.2027 12:00:00"),
                           ("il", "domain:       a.il\nvalidity:     02-03-2027"),
                           ("it", "Domain:             a.it\nExpire Date:        2027-03-02"),
                           ("sk", "Domain:    a.sk\nValid Until:   2027-03-02"),
                           ("pl", "DOMAIN NAME:   a.pl\nrenewal date:   2027.03.02 12:54:27"),
                           ("is", "domain:       a.is\nexpires:      March  2 2027"),
                           ("tr", "** Domain Name: a.tr\nExpires on..............: 2027-Mar-02."),
                           ("kr", "Domain Name                 : a.kr\nExpiration Date             : 2027. 03. 02."),
                           ("tw", "Domain Name: a.tw\n   Record expires on 2027-03-02 23:59:59 (UTC+8)"),
                           ("ee", "Domain:\nname:       a.ee\nexpire:     2027-03-02\n\nRegistrar:\nname:  Someone"),
                           ("md", "Domain  name:   a.md\nExpires    on:     2027-03-02")):
            self.assertEqual(dom.whois_end("a." + tld, lines), datetime.date(2027, 3, 2), lines)

    def test_unsure_is_not_read(self):
        for tld, lines in (("pt", "Domain: a.pt\nExpiration Date: 02/03/2027"),
                           ("de", "Domain: a.de\nvalidity: 2027-03-02"),
                           ("com", "Domain: a.com\nrenewal date: 2020-03-02"),
                           ("pl", "DOMAIN NAME: a.pl\nrenewal date: not defined"),
                           ("ee", "Domain:\n\nRegistrar:\nname: a.ee\nexpire: 2027-03-02"),
                           ("com", "Domain: a.com\nRegistrar Registration Expiration Date: 2027-03-02")):
            self.assertRaises(ValueError, dom.whois_end, "a." + tld, lines)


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
