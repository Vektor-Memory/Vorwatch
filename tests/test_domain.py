#!/usr/bin/env python3
"""vorwatch-domain and its DNS client: registration, DNS and mail records, hostile answers. Loopback servers only."""
import datetime
import http.server
import importlib.machinery
import importlib.util
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_t", os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


dq, dom = load("vorwatch-dnsq"), load("vorwatch-domain")
NUMBER = {v: k for k, v in dq.KINDS.items()}


def wire(name):
    return b"".join(bytes([len(p)]) + p.encode("latin-1") for p in name.split(".") if p) + b"\0"


def rr(owner, kind, value):
    if kind == "TXT":
        raw = value.encode()
        value = b"".join(bytes([len(raw[i:i + 255])]) + raw[i:i + 255] for i in range(0, len(raw), 255))
    elif kind in ("CNAME", "NS"):
        value = wire(value)
    elif kind == "MX":
        value = struct.pack(">H", value[0]) + wire(value[1])
    elif kind == "CAA":
        value = b"\0\x05issue" + value.encode()
    elif kind == "SOA":
        value = b"\0\0" + b"\0" * 20
    elif kind == "A":
        value = socket.inet_aton(value)
    return wire(owner) + struct.pack(">HHIH", dq.KINDS[kind], 1, 60, len(value)) + value


class Dns:
    """answers from {name: {kind: [values]}}; a name that is not there does not exist. bend(query, kind) may forge the answer."""
    def __init__(self, zone, soa="", bend=None):
        self.zone, self.soa, self.bend, self.asked = zone, soa, bend, []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.at = ("127.0.0.1", self.sock.getsockname()[1])
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                q, who = self.sock.recvfrom(1500)
            except OSError:
                return
            pos, labels = 12, []
            while q[pos]:
                labels.append(q[pos + 1:pos + 1 + q[pos]].decode())
                pos += q[pos] + 1
            name, kind = ".".join(labels), NUMBER[struct.unpack(">H", q[pos + 1:pos + 3])[0]]
            self.asked.append((name, kind))
            forged = self.bend and self.bend(q, kind)
            for data in forged if forged else [self.answer(q[:2], q[12:pos + 5], name, kind, q[pos + 5:])]:
                self.sock.sendto(data, who)

    def answer(self, qid, question, name, kind, extra=b""):
        rows, rcode = [], 0
        while True:
            here = self.zone.get(name)
            if here is None:
                rcode = 3
            elif here == "error":
                rcode = 2
            elif "CNAME" in here:
                rows.append(rr(name, "CNAME", here["CNAME"]))
                name = here["CNAME"]
                continue
            else:
                rows += [rr(name, kind, v) for v in here.get(kind, [])]
            break
        soa = [rr(self.soa, "SOA", None)] if rcode == 3 and self.soa else []
        if rcode == 0 and not rows:      # no data: a real server proves it with the zone's SOA record
            soa = [rr(name, "SOA", None)]
        # EDNS: the DO bit of the question is given back, as RFC 3225 asks
        opt = [b"\0" + struct.pack(">HHIH", 41, 1232, struct.unpack(">I", extra[5:9])[0] & 0x8000, 0)] if extra[1:3] == b"\0\x29" else []
        return qid + struct.pack(">HHHHH", 0x8180 | rcode, 1, len(rows), len(soa), len(opt)) + question + b"".join(rows + soa + opt)


class Rdap(http.server.BaseHTTPRequestHandler):
    docs, seen = {}, []

    def do_GET(self):
        Rdap.seen.append(self.path)
        doc = Rdap.docs.get(self.path.rsplit("/", 1)[1])
        if doc == "trickle":
            self.send_response(200)
            self.end_headers()
            try:
                for _ in range(60):
                    self.wfile.write(b" ")
                    self.wfile.flush()
                    time.sleep(0.1)
            except OSError:
                pass
            return
        if doc == "redirect":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/x")
            return self.end_headers()
        body = doc if isinstance(doc, bytes) else json.dumps(doc or {}).encode()
        self.send_response(200 if doc else 404)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


GOOD = {"SOA": [None], "DNSKEY": [b"x"], "DS": [b"x"], "CAA": ["ca.example"], "NS": ["ns1.host.example"], "A": ["192.0.2.1"]}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
        self.env.update(VORWATCH_CLOUD_CONF=self.file("c.conf"), VORWATCH_CLOUD_LEDGER=self.file("l.jsonl"), VORWATCH_DIR=self.tmp.name,
                        VORWATCH_DOMAINS="mine.example", VORWATCH_MAIL_DOMAINS="mine.example")
        Rdap.seen, Rdap.docs = [], {}

    def file(self, name):
        return os.path.join(self.tmp.name, name)

    def dns(self, zone, **more):
        s = Dns(dict({"ns1.host.example": {"A": ["192.0.2.9"]}}, **zone), **more)
        self.addCleanup(s.sock.close)
        self.env["VORWATCH_DNS_SERVER"] = "%s:%d" % s.at
        return s

    def cli(self, *args, helper="vorwatch-domain"):
        r = subprocess.run([sys.executable, os.path.join(BIN, helper)] + list(args), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           env=self.env, timeout=90)
        out = r.stdout.decode()
        self.assertEqual(r.returncode, 0, out + r.stderr.decode())
        rows = [l.split("\t") for l in out.splitlines()]
        self.assertTrue(helper == "vorwatch-cloud" or out.startswith("OK\tself-test"), out)
        self.assertNotIn("\x1b", out)
        return ([r for r in rows if r[0] == "FIND" and len(r) == 7], [r for r in rows if r[0] == "FIND" and len(r) > 7],
                [r[2] for r in rows if r[0] == "ERR"], out)

    def on(self, *names):
        for n in names:
            self.cli("on", n, helper="vorwatch-cloud")


class Domain(Base):
    def test_off_by_default_and_silent(self):
        s = self.dns({"mine.example": GOOD})
        self.env["VORWATCH_RDAP_BASE"] = "http://127.0.0.1:1/"
        for args in ((), ("mail",)):
            finds, extra, errors, out = self.cli(*args)
            self.assertEqual((finds, extra, errors), ([], [], []))
            self.assertIn("not run", out)
        self.assertEqual(s.asked, [])
        self.assertFalse(os.path.exists(self.file("l.jsonl")))

    def test_offline_mode_wins(self):
        s = self.dns({"mine.example": GOOD})
        self.on("domain-dns", "domain-rdap", "dns-mail")
        self.env["VORWATCH_OFFLINE"] = "true"
        for args in ((), ("mail",)):
            self.assertIn("not run", self.cli(*args)[3])
        self.assertEqual(s.asked, [])

    def test_healthy_domain_is_quiet_and_calls_are_recorded(self):
        s = self.dns({"mine.example": GOOD, "www.mine.example": {"CNAME": "mine.example"}})
        self.on("domain-dns")
        finds, extra, errors, out = self.cli()
        self.assertEqual((finds, extra, errors), ([], [], []), out)
        self.assertIn("2 host name(s), CAA present, DNSSEC present", out)
        with open(self.file("l.jsonl")) as f:
            self.assertEqual(len(f.readlines()), len(s.asked))

    def test_only_listed_domains_are_asked_for(self):
        s = self.dns({"mine.example": GOOD})
        self.env["VORWATCH_CT_KNOWN"] = "a.mine.example other.example notmine.example bad_\x1b[31m.mine.example"
        self.on("domain-dns")
        self.cli()
        self.assertIn(("a.mine.example", "A"), s.asked)
        asked = {n for n, _ in s.asked if not n.endswith(".invalid")}
        self.assertEqual(asked, {"mine.example", "www.mine.example", "a.mine.example", "ns1.host.example"})

    def test_aliases_that_lead_nowhere(self):
        zone = {"mine.example": GOOD, "ok.mine.example": {"CNAME": "live.host.example"}, "live.host.example": {"A": ["192.0.2.3"]},
                "app.mine.example": {"CNAME": "old-shop.azurewebsites.net"}, "x.mine.example": {"CNAME": "gone.host.example"},
                "self.mine.example": {"CNAME": "nothere.mine.example"}, "pages.mine.example": {"CNAME": "me.github.io"},
                "me.github.io": {"A": ["192.0.2.4"]}, "txt.mine.example": {"CNAME": "empty.host.example"}, "empty.host.example": {}}
        self.dns(zone, soa="host.example")
        self.env["VORWATCH_CT_KNOWN"] = " ".join(n for n in zone if n.endswith(".mine.example"))
        self.on("domain-dns")
        finds, extra, errors, out = self.cli()
        self.assertEqual({(f[3].split(".")[0], f[2]) for f in finds}, {("app", "HIGH"), ("x", "MEDIUM"), ("self", "LOW")}, out)
        self.assertEqual(errors, [])
        self.assertIn("this was not tried", [f for f in finds if f[3].startswith("app")][0][5])
        self.assertIn("pages.mine.example -> me.github.io", out)

    def test_unregistered_target(self):
        self.dns({"mine.example": GOOD, "www.mine.example": {"CNAME": "a.deadcorp.test"}}, soa="test")
        self.on("domain-dns")
        finds = self.cli()[0]
        self.assertEqual([(f[2], f[3]) for f in finds], [("HIGH", "www.mine.example")])
        self.assertIn("looks unregistered", finds[0][4])

    def test_names_from_the_last_certificate_check(self):
        self.dns({"mine.example": GOOD, "old.mine.example": {"CNAME": "gone.host.example"}})
        with open(self.file("extra-findings.txt"), "w") as f:
            for name in ("old.mine.example", "old.other.example", "*.mine.example"):
                f.write("cloud\tcloud\tLOW\t%s\ta certificate exists for a name you did not list\tw\tf\n" % name)
        self.on("domain-dns")
        self.assertEqual([f[3] for f in self.cli()[0]], ["old.mine.example"])

    def test_name_servers_dnssec_caa(self):
        bare = {"SOA": [None], "NS": ["ns1.host.example", "ns.gone.example"], "A": ["192.0.2.1"]}
        self.dns({"mine.example": bare})
        self.on("domain-dns")
        finds, extra, errors, _ = self.cli()
        self.assertEqual([f[2] for f in finds], ["HIGH"])
        self.assertIn("ns.gone.example does not exist", finds[0][4])
        self.assertEqual(sorted(f[4] for f in extra), ["no CAA record", "no DNSSEC"])
        self.assertTrue(all(f[7].startswith("extra tier") for f in extra))
        self.dns({"mine.example": dict(GOOD, DNSKEY=[])})
        self.assertIn("DNSSEC looks broken", self.cli()[0][0][4])

    def test_failures_are_said(self):
        self.dns({"mine.example": GOOD, "www.mine.example": "error"})
        self.on("domain-dns")
        finds, _, errors, _ = self.cli()
        self.assertEqual((finds, len(errors)), ([], 1))
        self.assertIn("www.mine.example", errors[0])

    def test_resolver_that_invents_addresses(self):
        def bend(q, kind):
            return [q[:2] + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0) + q[12:-11] + b"\xc0\x0c" + rr("", "A", "192.0.2.66")[1:]]
        self.dns({}, bend=bend)
        self.on("domain-dns")
        finds, _, errors, _ = self.cli()
        self.assertEqual((finds, len(errors)), ([], 1))
        self.assertIn("names that do not exist", errors[0])


class Registration(Base):
    def setUp(self):
        super().setUp()
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Rdap)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.server_close)
        self.addCleanup(s.shutdown)
        self.base = self.env["VORWATCH_RDAP_BASE"] = "http://127.0.0.1:%d/v1" % s.server_port
        self.on("domain-rdap")

    def doc(self, days, status=("client transfer prohibited",), **more):
        day = datetime.datetime.now(datetime.timezone.utc).date() + datetime.timedelta(days)
        return dict({"ldhName": "MINE.EXAMPLE", "status": list(status), "events": [
            {"eventAction": "registration", "eventDate": "2001-01-01T00:00:00Z"},
            {"eventAction": "expiration", "eventDate": "%sT04:00:00Z" % day}]}, **more)

    def test_end_dates(self):
        for days, want in ((200, []), (31, []), (20, ["MEDIUM"]), (3, ["HIGH"]), (-2, ["HIGH"])):
            Rdap.docs = {"mine.example": self.doc(days)}
            finds, extra, errors, out = self.cli()
            self.assertEqual(([f[2] for f in finds], extra, errors), (want, [], []), (days, out))
        self.assertEqual(set(Rdap.seen), {"/v1/domain/mine.example"})

    def test_status(self):
        for status, severity, words in (("client hold", "HIGH", "on hold"), ("redemption period", "HIGH", "has ended")):
            Rdap.docs = {"mine.example": self.doc(200, (status, "client transfer prohibited"))}
            finds = self.cli()[0]
            self.assertEqual([f[2] for f in finds], [severity])
            self.assertIn(words, finds[0][4])
        Rdap.docs = {"mine.example": self.doc(200, ("active", "auto renew period"))}
        finds, extra, _, _ = self.cli()
        self.assertEqual((finds, [f[4] for f in extra]), ([], ["no transfer lock"]))

    def test_bad_answers_are_said_and_never_a_clean_result(self):
        bad = {"404": None, "redirect": "redirect", "other domain": self.doc(200, ldhName="other.example"), "a list": [1],
               "no date": self.doc(200, events=[]), "odd events": self.doc(200, events=[1, {"eventAction": "expiration", "eventDate": "9999-99-99"}]),
               "events is a number": self.doc(200, events=7), "deep": b'{"a":' + b"[" * 200000, "not json": b"\x1b[31m<html>",
               "too large": b" " * (dom.RDAP_BYTES + 10)}
        for what, doc in bad.items():
            Rdap.docs = {"mine.example": doc}
            finds, _, errors, out = self.cli()
            self.assertEqual((finds, len(errors)), ([], 1), (what, out))

    def test_hostile_text_is_not_printed(self):
        Rdap.docs = {"mine.example": self.doc(200, ("active\nFIND\tcloud\tHIGH\tx\ty\tz\tw", "\x1b]0;x"), remarks="\x1b[2J")}
        finds, _, errors, out = self.cli()
        self.assertEqual((finds, errors), ([], []), out)

    def test_trickle_is_cut(self):
        Rdap.docs = {"slow.example": "trickle"}
        old = {k: os.environ.get(k) for k in self.env if k.startswith("VORWATCH_")}
        os.environ.update({k: v for k, v in self.env.items() if k.startswith("VORWATCH_")})
        was, dom.RDAP_SECONDS = dom.RDAP_SECONDS, 1
        try:
            start = time.monotonic()
            with self.assertRaises(OSError):
                dom.fetch(self.base + "/domain/slow.example", "x")
            self.assertLess(time.monotonic() - start, 4)
        finally:
            dom.RDAP_SECONDS = was
            for k, v in old.items():
                os.environ.pop(k) if v is None else os.environ.update({k: v})

    def test_registry_list(self):
        table = dom.registries({"services": [[["com", "NET"], ["http://plain.example/", "https://rdap.one.example/v1/"]],
                                             [["bad"], ["https://a.example/\x1b", "file:///etc/passwd", "https://127.0.0.1/"]],
                                             [["uk"], ["https://rdap.uk.example"]]]})
        self.assertEqual(table, {"com": "https://rdap.one.example/v1/", "net": "https://rdap.one.example/v1/", "uk": "https://rdap.uk.example/"})
        self.assertEqual(dom.registry_for("shop.co.uk", table), "https://rdap.uk.example/")
        self.assertIsNone(dom.registry_for("shop.zz", table))


class Mail(Base):
    def look(self, zone, **more):
        self.dns(zone, **more)
        self.on("dns-mail")
        finds, _, errors, out = self.cli("mail")
        return [(f[2], f[4]) for f in finds], errors, out

    def zone(self, spf="v=spf1 include:_spf.host.example -all", dmarc="v=DMARC1; p=reject", **more):
        return dict({"mine.example": {"TXT": ["other", spf], "MX": [(10, "mx.host.example")]}, "_dmarc.mine.example": {"TXT": [dmarc]},
                     "_spf.host.example": {"TXT": ["v=spf1 ip4:192.0.2.0/24 ~all"]}, "mx.host.example": {"A": ["192.0.2.5"]}}, **more)

    def test_healthy(self):
        finds, errors, out = self.look(self.zone())
        self.assertEqual((finds, errors), ([], []), out)
        self.assertIn("SPF 1 lookup(s), DMARC reject, 1 MX record(s)", out)

    def test_cloud_dns_runs_the_same_check(self):
        self.look(self.zone(spf="v=spf1 +all"))
        self.assertEqual(len(self.cli("dns", helper="vorwatch-cloud")[0]), 1)

    def test_spf(self):
        for spf, want in (("v=spf1 +all", "does not restrict"), ("v=spf1 all", "does not restrict"), ("v=spf1 mx", "does not restrict"),
                          ("v=spf1 ?all", "does not restrict"), ("v=spf1 include:gone.host.example -all", "does not exist"),
                          ("v=spf1 include:mx.host.example -all", "no SPF record"), ("v=spf1 include:a\x1bb.example -all", "not a host name"),
                          ("v=spf1 " + "a:a.host.example " * 11 + "-all", "more than 10")):
            finds, errors, out = self.look(self.zone(spf=spf))
            self.assertEqual((len(finds), errors), (1, []), (spf, out))
            self.assertIn(want, finds[0][1])
        for spf in ("v=spf1 redirect=_spf.host.example", "v=spf1 -all", "v=spf1 include:%{i}.x.example ~all", "v=spf1 include:mine.example -all"):
            self.assertEqual(self.look(self.zone(spf=spf))[:2], ([], []), spf)

    def test_spf_that_never_ends_is_bounded(self):
        zone = {"s%d.host.example" % i: {"TXT": ["v=spf1 include:s%d.host.example include:s%d.host.example -all" % (i + 1, i + 50)]} for i in range(200)}
        s = self.dns(self.zone(spf="v=spf1 include:s0.host.example -all", **zone))
        self.on("dns-mail")
        finds = self.cli("mail")[0]
        self.assertEqual(len(finds), 1)
        self.assertLess(len(s.asked), 40)

    def test_dmarc(self):
        for dmarc, want in (("v=DMARC1; p=none", ["LOW"]), ("v=DMARC1; rua=mailto:x@mine.example", ["MEDIUM"]), ("v=DMARC1;p=reject;sp=none", ["LOW"]),
                            ("v=DMARC1; p=quarantine; pct=20", ["LOW"]), ("v=DMARC1; p=quarantine; pct=100", [])):
            self.assertEqual([f[0] for f in self.look(self.zone(dmarc=dmarc))[0]], want, dmarc)

    def test_a_name_under_the_domain_is_covered_by_the_domain(self):
        self.env["VORWATCH_MAIL_DOMAINS"] = "news.mine.example"
        zone = self.zone(**{"news.mine.example": {"TXT": ["v=spf1 -all"]}})
        self.assertEqual(self.look(zone)[0], [])
        zone["_dmarc.mine.example"] = {"TXT": ["v=DMARC1; p=reject; sp=none"]}
        self.assertEqual([f[0] for f in self.look(zone)[0]], ["LOW"])

    def test_mx(self):
        for mx, want in (([(0, "")], []), ([], []), ([(5, "gone.host.example")], ["MEDIUM"]), ([(5, "192.0.2.1")], ["MEDIUM"])):
            zone = self.zone()
            zone["mine.example"]["MX"] = mx
            self.assertEqual([f[0] for f in self.look(zone)[0]], want, mx)
        self.assertEqual([f[0] for f in self.look(zone_with_free_mx(self.zone()), soa="test")[0]], ["HIGH"])


class Web(Base):
    """aliases to GitHub Pages and S3, with a stand-in for the service"""
    pages = {}
    seen = []

    def setUp(self):
        super().setUp()
        Web.pages, Web.seen = {}, []

        class Site(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                Web.seen.append((self.headers["Host"], self.path))
                status, body, *to = Web.pages[self.headers["Host"]]
                self.send_response(status)
                self.send_header("Location", to[0] if to else "http://127.0.0.1:1/never")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.server_close)
        self.addCleanup(s.shutdown)
        self.env["VORWATCH_WEB_SERVER"] = "127.0.0.1:%d" % s.server_port
        targets = {"gone": "me.github.io", "bucket": "b.s3-website-eu-west-1.amazonaws.com", "live": "me.github.io",
                   "words": "me.github.io", "cross": "me.github.io", "other": "x.netlify.app"}
        zone = {"mine.example": GOOD}
        for name, target in targets.items():
            zone[name + ".mine.example"], zone[target] = {"CNAME": target}, {"A": ["192.0.2.4"]}
        self.dns(zone)
        self.env["VORWATCH_CT_KNOWN"] = " ".join(n for n in zone if n.endswith(".mine.example"))
        missing = b"<p>There isn't a GitHub Pages site here.</p>"
        Web.pages = {"gone.mine.example": (404, missing), "live.mine.example": (200, b"hello"),
                     "bucket.mine.example": (404, b"<li>Code: NoSuchBucket</li>"), "words.mine.example": (200, missing),
                     "cross.mine.example": (404, b"<Code>NoSuchBucket</Code>")}
        self.on("domain-dns")

    def test_only_the_nothing_here_answer_is_reported(self):
        self.on("domain-web")
        finds, _, errors, out = self.cli()
        self.assertEqual(sorted((f[3].split(".")[0], f[2]) for f in finds), [("bucket", "HIGH"), ("gone", "HIGH")], out)
        self.assertEqual(errors, [])
        left = [l for l in out.splitlines() if "not checked whether" in l][0]
        for name in ("live", "words", "cross", "other"):
            self.assertIn(name + ".mine.example", left)
        self.assertNotIn("gone.mine.example", left)
        self.assertNotIn("other.mine.example", [h for h, _ in Web.seen])
        self.assertEqual({p for _, p in Web.seen}, {"/"})

    def test_off_by_default(self):
        finds, _, errors, out = self.cli()
        self.assertEqual((finds, errors, Web.seen), ([], [], []), out)
        self.assertIn("domain-web", out)

    def test_no_answer_is_not_checked(self):
        self.on("domain-web")
        self.env["VORWATCH_WEB_SERVER"] = "127.0.0.1:1"
        finds, _, errors, out = self.cli()
        self.assertEqual(finds, [], out)
        self.assertIn("5 alias(es) under mine.example were not checked", errors[0])

    def proofs(self):
        self.on("domain-web")
        self.env["VORWATCH_SITE_PROOF"] = word = "made-up-word-0123456789"
        Web.pages.update({"live.mine.example": (200, word.encode() + b"\n"), "words.mine.example": (200, b"someone else"),
                          "cross.mine.example": (404, b""), "other.mine.example": (200, word.encode())})
        return word

    def test_proof_file_tells_your_sites_from_others(self):
        word = self.proofs()
        finds, _, errors, out = self.cli()
        self.assertEqual(sorted((f[3].split(".")[0], f[2]) for f in finds),
                         [("bucket", "HIGH"), ("cross", "MEDIUM"), ("gone", "HIGH"), ("words", "MEDIUM")], out)
        self.assertEqual(errors, [])
        self.assertNotIn("not checked whether", out)      # live and other (Netlify) showed the file
        self.assertIn(("other.mine.example", "/vorwatch-%s.txt" % word), Web.seen)
        self.assertNotIn(word, out)
        with open(self.file("l.jsonl")) as f:
            self.assertNotIn(word, f.read())

    def test_a_server_error_or_a_redirect_elsewhere_is_not_checked(self):
        self.proofs()
        Web.pages.update({"words.mine.example": (503, b""), "cross.mine.example": (302, b"")})
        finds, _, errors, out = self.cli()
        self.assertEqual(sorted(f[3].split(".")[0] for f in finds), ["bucket", "gone"], out)
        self.assertIn("2 alias(es) under mine.example were not checked", errors[0])

    def test_a_weak_proof_word_is_not_used(self):
        self.on("domain-web")
        self.env["VORWATCH_SITE_PROOF"] = "short"
        _, _, errors, out = self.cli()
        self.assertEqual({p for _, p in Web.seen}, {"/"}, out)
        self.assertIn("VORWATCH_SITE_PROOF must be", errors[0])

    def test_redirect_to_https_is_followed_only_with_a_good_certificate(self):
        word = self.proofs()
        crt, key = self.file("s.crt"), self.file("s.key")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-keyout", key, "-out", crt,
                        "-subj", "/CN=live.mine.example", "-addext", "subjectAltName=DNS:live.mine.example"],
                       check=True, capture_output=True,
                       # an OPENSSL_CONF that names no file (a removed Python distribution leaves one) stops openssl
                       env={k: v for k, v in os.environ.items() if k != "OPENSSL_CONF" or os.path.isfile(v)})

        class Secure(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(word.encode())

            def log_message(self, *a):
                pass

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(crt, key)
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Secure)
        s.handle_error = lambda *a: None
        s.socket = ctx.wrap_socket(s.socket, server_side=True)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.server_close)
        self.addCleanup(s.shutdown)
        self.env["VORWATCH_WEB_TLS_SERVER"] = "127.0.0.1:%d" % s.server_port
        for name in ("live", "words"):
            host = name + ".mine.example"
            Web.pages[host] = (301, b"", "https://%s/vorwatch-%s.txt" % (host, word))
        _, _, errors, out = self.cli()        # the certificate is not trusted yet
        self.assertIn("2 alias(es) under mine.example were not checked", errors[0])
        self.env["SSL_CERT_FILE"] = crt
        finds, _, errors, out = self.cli()
        self.assertIn("1 alias(es) under mine.example were not checked", errors[0])      # words: a certificate for another name
        self.assertNotIn("live.mine.example", [f[3] for f in finds], out)
        self.assertNotIn("live.mine.example", errors[0])

    def test_inside_addresses_are_never_asked(self):
        self.assertIsNone(dom.public_address(["127.0.0.1", "10.0.0.1", "169.254.169.254", "192.168.1.1", "x", "::1"]))
        self.assertEqual(dom.public_address(["10.0.0.1", "8.8.8.8"]), "8.8.8.8")


class Whois(Base):
    """a registry without RDAP, with a stand-in WHOIS server"""
    def setUp(self):
        super().setUp()
        self.answers, self.seen = {"zz": "refer: x\nwhois:        whois.nic.zz\n"}, []
        s = socket.socket()
        self.addCleanup(s.close)
        s.bind(("127.0.0.1", 0))
        s.listen(5)

        def serve():
            while True:
                try:
                    c, _ = s.accept()
                    with c:
                        q = c.makefile("rb").readline().decode().strip()
                        self.seen.append(q)
                        c.sendall(self.answers.get(q, "").encode())
                except OSError:
                    return
        threading.Thread(target=serve, daemon=True).start()
        self.env["VORWATCH_WHOIS_SERVER"] = "127.0.0.1:%d" % s.getsockname()[1]
        self.env["VORWATCH_DOMAINS"] = "mine.zz"
        self.on("domain-rdap")

    def run_check(self):
        was, fetch = dict(os.environ), dom.fetch
        os.environ.clear()
        os.environ.update(self.env)
        dom.fetch = lambda url, sent: {"services": [[["com"], ["https://rdap.one.example/"]]]}
        try:
            run = dom.vwp.Run()
            dom.check_registration(run, ["mine.zz"])
            return run
        finally:
            dom.fetch = fetch
            os.environ.clear()
            os.environ.update(was)

    def answer(self, days, *lines, form="%Y-%m-%dT04:00:00Z"):
        day = datetime.datetime.now(datetime.timezone.utc).date() + datetime.timedelta(days)
        self.answers["mine.zz"] = "\n".join(("Domain Name: MINE.ZZ", "Registry Expiry Date: " + day.strftime(form)) + lines)
        return day

    def test_end_date(self):
        self.on("domain-whois")
        for days, want in ((200, []), (20, ["MEDIUM"]), (-2, ["HIGH"])):
            day = self.answer(days, "Registrar Registration Expiration Date: 1999-01-01")
            run = self.run_check()
            self.assertEqual([f[1] for f in run.finds], want, run.finds)
            self.assertIn("ends on %s by WHOIS" % day, str(run.stats))
        self.assertEqual(self.seen[:2], ["zz", "mine.zz"])
        with open(self.file("l.jsonl")) as f:
            self.assertEqual(len(f.readlines()), len(self.seen))

    def test_unsure_is_not_checked(self):
        self.on("domain-whois")
        bad = ("", "No match for mine.zz", "Domain Name: other.zz\nExpiry Date: 2020-01-01",
               "domain: mine.zz", "domain: mine.zz\nexpires: 03/04/2020", "domain: mine.zz\nexpires: 03.04.2020",
               "domain: mine.zz\nexpires: 2020-13-01", "domain: mine.zz\nexpires: 2020-01-01\nExpiry Date: 2021-01-01",
               "domain: mine.zz\nRegistrar Registration Expiration Date: 2020-01-01", "Expiry Date: 2020-01-01",
               "x" * (dom.WHOIS_BYTES + 10))
        for text in bad:
            self.answers["mine.zz"] = text
            run = self.run_check()
            self.assertEqual(run.finds, [], text[:80])
            self.assertIn("not checked", str(vars(run)), text[:80])
        self.answers["zz"] = "domain: ZZ\n"
        self.seen.clear()
        self.assertIn("names no WHOIS server", str(vars(self.run_check())))
        self.assertEqual(self.seen, ["zz"])

    def test_clear_date_forms(self):
        for text in ("2031-02-03", "2031.02.03 10:00:00", "2031/02/03", "20310203", "03-Feb-2031", "2031-02-03T00:00:00+01:00"):
            self.assertEqual(dom.whois_day(text), datetime.date(2031, 2, 3), text)
        for text in ("02/03/2031", "3 February 2031", "2031-2-3", "soon", "2031-02/03"):
            self.assertIsNone(dom.whois_day(text), text)

    def test_off_by_default(self):
        run = self.run_check()
        self.assertEqual((run.finds, self.seen), ([], []))
        self.assertIn("domain-whois", str(vars(run)))


def zone_with_free_mx(zone):
    zone["mine.example"]["MX"] = [(5, "mx.deadcorp.test")]
    return zone


class Hostile(unittest.TestCase):
    """the DNS client by itself"""
    def server(self, bend):
        s = Dns({}, bend=bend)
        self.addCleanup(s.sock.close)
        return s.at

    def refused(self, bend, most=9):
        start = time.monotonic()
        with self.assertRaises(OSError):
            dq.ask(self.server(bend), "mine.example", "A")
        self.assertLess(time.monotonic() - start, most)

    def test_broken_packets(self):
        def head(q, flags=0x8180, an=1):
            return q[:2] + struct.pack(">HHHHH", flags, 1, an, 0, 0) + q[12:-11]
        for tail in (b"\xc0\xff", b"\xc0", b"\x80abc", b"\x3fab", b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 0, 60000), b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 0, 3) + b"abc", b""):
            self.refused(lambda q, k: [head(q) + tail])
        at = 12 + len(wire("mine.example")) + 4
        self.refused(lambda q, k: [head(q) + struct.pack(">H", 0xC000 | at)])             # points at itself
        self.refused(lambda q, k: [head(q, an=65535)])

    def test_forged_answers_are_not_used(self):
        def bend(q, kind):
            real = rr("mine.example", "A", "192.0.2.1")
            fake = rr("mine.example", "A", "192.0.2.66")
            top = struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0)
            wrong_id = bytes([q[0] ^ 1, q[1]]) + top + q[12:-11] + fake
            wrong_name = q[:2] + top + wire("evil.example") + b"\0\x01\0\x01" + fake
            stray = q[:2] + struct.pack(">HHHHH", 0x8180, 1, 2, 0, 0) + q[12:-11] + rr("evil.example", "A", "192.0.2.66") + real
            return [b"", b"x", wrong_id, wrong_name, stray]
        self.assertEqual(dq.ask(self.server(bend), "mine.example", "A").records, ["192.0.2.1"])

    def test_silence_ends(self):
        self.refused(lambda q, k: [b"x"], most=dq.LIMIT + 1)

    def test_alias_loop_and_odd_names(self):
        def bend(q, kind):
            rows = rr("mine.example", "CNAME", "b.example") + rr("b.example", "CNAME", "mine.example")
            return [q[:2] + struct.pack(">HHHHH", 0x8180, 1, 2, 0, 0) + q[12:-11] + rows]
        self.assertLess(len(dq.ask(self.server(bend), "mine.example", "A").chain), 4)

        def odd(q, kind):
            return [q[:2] + struct.pack(">HHHHH", 0x8183, 1, 1, 0, 0) + q[12:-11] + rr("mine.example", "CNAME", "a\x1b[31m\t\n.example")]
        target = dq.ask(self.server(odd), "mine.example", "A").chain[0]
        self.assertTrue(target.isprintable() and "\t" not in target)
        self.assertEqual(dq.host_name(target), "")

    def test_tcp_trickle_is_cut(self):
        t = socket.socket()
        self.addCleanup(t.close)
        t.bind(("127.0.0.1", 0))
        t.listen(1)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(u.close)
        u.bind(t.getsockname())

        def serve():
            q, who = u.recvfrom(1500)
            u.sendto(q[:2] + b"\x83\x80" + q[4:], who)
            c, _ = t.accept()
            try:
                c.sendall(b"\xff\xff")
                for _ in range(100):
                    c.sendall(b"\0")
                    time.sleep(0.1)
            except OSError:
                pass
        threading.Thread(target=serve, daemon=True).start()
        was, dq.LIMIT = dq.LIMIT, 1.5
        try:
            start = time.monotonic()
            with self.assertRaises(OSError):
                dq.ask(t.getsockname(), "mine.example", "A")
            self.assertLess(time.monotonic() - start, 4)
        finally:
            dq.LIMIT = was


if __name__ == "__main__":
    unittest.main()
