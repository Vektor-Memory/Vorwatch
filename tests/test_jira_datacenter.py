#!/usr/bin/env python3
"""Jira Data Center as vorwatch talks to it (a token and no e-mail): Bearer sign-in, the /rest/api/2 addresses, filing,
not filing twice, and closing. A stand-in that answers only what Data Center has; no real Jira, no outside network."""
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse

BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")
TOKEN = "stand-in-token"
ALERT = "LIB-VULN-WATCH: npm gone 1.0 has GHSA-aaaa-bbbb-cccc (CRITICAL), fixed in 2.0"
SCAN = "STAT\tnpm\t3\t1\nOK\tcomplete\n"


class DataCenter(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def answer(self):
        s, url = self.server, urllib.parse.urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        s.seen.append((self.command, url.path, self.headers.get("Authorization")))
        if self.headers.get("Authorization") != "Bearer " + TOKEN:
            return self.reply(401, {})
        parts = url.path.split("/")
        if self.command == "GET" and url.path == "/rest/api/2/search":
            jql = urllib.parse.parse_qs(url.query)["jql"][0]
            label = jql.split('labels = "')[1].split('"')[0]
            found = [{"key": k, "fields": {"summary": t["summary"], "description": t["description"]}}
                     for k, t in s.tickets.items() if label in t["labels"] and not (t["done"] and "statusCategory != Done" in jql)]
            return self.reply(200, {"startAt": 0, "total": len(found), "issues": found})
        if self.command == "POST" and url.path == "/rest/api/2/issue":
            key = "OPS-%d" % (len(s.tickets) + 1)
            s.tickets[key] = dict(json.loads(body)["fields"], done=False, comments=[])
            return self.reply(201, {"id": "1000", "key": key})
        if parts[1:5] == ["rest", "api", "2", "issue"] and len(parts) == 7 and parts[5] in s.tickets:
            ticket = s.tickets[parts[5]]
            if parts[6] == "comment" and self.command == "POST":
                ticket["comments"].append(json.loads(body)["body"])
                return self.reply(201, {"id": "1"})
            if parts[6] == "transitions" and self.command == "GET":
                return self.reply(200, {"transitions": [{"id": "41", "to": {"statusCategory": {"key": "done"}}}]})
            if parts[6] == "transitions" and self.command == "POST":
                ticket["done"] = json.loads(body)["transition"]["id"] == "41"
                return self.reply(204, None)
        self.reply(404, {})          # the Cloud search address among others

    def reply(self, code, data):
        self.send_response(code)
        self.end_headers()
        if data is not None:
            self.wfile.write(json.dumps(data).encode())

    do_GET = do_POST = answer


class Flow(unittest.TestCase):
    def setUp(self):
        self.server = s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), DataCenter)
        s.seen, s.tickets = [], {}
        threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.server_close)
        self.addCleanup(s.shutdown)
        self.tmp = tempfile.TemporaryDirectory(prefix="vwdc-")
        self.addCleanup(self.tmp.cleanup)
        d = self.tmp.name
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
        self.env.update(VORWATCH_CLOUD_CONF=os.path.join(d, "cloud.conf"), VORWATCH_DIR=d,
                        VORWATCH_CONFIG=os.path.join(d, "none"), VORWATCH_NOTIFY_NAME="web1", VORWATCH_RETRY_WAITS="",
                        VORWATCH_JIRA_URL="http://127.0.0.1:%d" % s.server_port, VORWATCH_JIRA_PROJECT="OPS",
                        VORWATCH_JIRA_TOKEN=TOKEN, no_proxy="127.0.0.1", NO_PROXY="127.0.0.1")
        self.run_tool("vorwatch-cloud", "", "on", "jira")

    def run_tool(self, tool, text, *args):
        r = subprocess.run([sys.executable, os.path.join(BIN, tool)] + list(args), input=text, env=self.env,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r.stdout

    def test_file_once_and_close(self):
        self.assertIn("1 new ticket(s)", self.run_tool("vorwatch-notify-more", ALERT + "\n"))
        self.assertIn("0 new ticket(s), 1 already filed", self.run_tool("vorwatch-notify-more", ALERT + "\n"))
        os.remove(os.path.join(self.env["VORWATCH_DIR"], "tickets.json"))     # the tracker itself is asked too
        self.assertIn("0 new ticket(s), 1 already filed", self.run_tool("vorwatch-notify-more", ALERT + "\n"))
        self.assertEqual(list(self.server.tickets), ["OPS-1"])
        self.assertIn("jira: closed OPS-1", self.run_tool("vorwatch-ticketclose", SCAN))
        self.assertTrue(self.server.tickets["OPS-1"]["done"])
        self.assertEqual(len(self.server.tickets["OPS-1"]["comments"]), 1)
        self.assertEqual({a for _, _, a in self.server.seen}, {"Bearer " + TOKEN})
        self.assertFalse([p for _, p, _ in self.server.seen if p.startswith("/rest/api/3/")])


if __name__ == "__main__":
    unittest.main()
