"""Gotify, Mattermost, Matrix, Zulip, and the Healthchecks and Uptime Kuma pings, against local stand-ins with
made-up tokens. Nothing leaves this machine, and none of it has been run against the real services."""
import base64
import http.server
import importlib.machinery
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
TOOL = os.path.join(BIN, "vorwatch-notify-chat")
CHAT = ("gotify", "mattermost", "matrix", "zulip")
PINGS = ("healthchecks", "uptime-kuma")
# made up
GOTIFY, MATRIX, ZULIP = "AFakeGotify1.x", "syt_" + "ZmFrZQ_FakeFakeFakeFake_1a2B3c", "zulipFakeKey0123456789"
HOOK, UUID, PUSH = "fake1fake2fake3fake4fake5x", "00000000-1111-2222-3333-444444444444", "FakePush01"
TOKENS = (GOTIFY, MATRIX, ZULIP, HOOK, UUID, PUSH)
ALERTS = ("Critical file hash changed /etc/ssh/sshd_config by bob@corp.com from 10.1.2.3 password=hunter2abc @all @**everyone** "
          "<!channel> [click](http://evil.example/x)\nHEALTH-WATCH: minor\n")


class Stand(http.server.BaseHTTPRequestHandler):
    seen, answer = [], None    # answer: (status, body) for every request; None: what each service says when it works

    def log_message(self, *a):
        pass

    def reply(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        Stand.seen.append((self.command, self.path, dict(self.headers), body))
        good = b"ok" if "/hooks/" in self.path else b"OK" if "/ping/" in self.path else b'{"ok":true}'
        status, data = Stand.answer or (200, good)
        self.send_response(status)
        if status in (301, 302, 307, 308):
            self.send_header("Location", "/elsewhere")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = reply


class Push(unittest.TestCase):
    def setUp(self):
        Stand.seen, Stand.answer = [], None
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Stand)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.base = base = "http://127.0.0.1:%d" % srv.server_port
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.settings = dict(
            VORWATCH_GOTIFY_URL=base + "/", VORWATCH_GOTIFY_TOKEN=GOTIFY,
            VORWATCH_MATTERMOST_WEBHOOK_URL=base + "/hooks/" + HOOK, VORWATCH_MATRIX_URL=base,
            VORWATCH_MATRIX_TOKEN=MATRIX, VORWATCH_MATRIX_ROOM="!roomx:example.org",
            VORWATCH_ZULIP_URL=base, VORWATCH_ZULIP_EMAIL="bot@example.org", VORWATCH_ZULIP_API_KEY=ZULIP,
            VORWATCH_ZULIP_CHANNEL="ops", VORWATCH_HEALTHCHECKS_URL=base + "/ping/" + UUID,
            VORWATCH_UPTIME_KUMA_URL=base + "/api/push/" + PUSH + "?status=up&msg=OK&ping=")
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_") and "proxy" not in k.lower()}
        self.env.update(self.settings, VORWATCH_CLOUD_CONF=os.path.join(self.d, "cloud.conf"), VORWATCH_DIR=self.d,
                        VORWATCH_CONFIG=os.path.join(self.d, "none.conf"), VORWATCH_NOTIFY_NAME="web1", VORWATCH_RETRY_WAITS="")

    def on(self, *names):
        with open(self.env["VORWATCH_CLOUD_CONF"], "w") as f:
            f.write("".join("VORWATCH_CLOUD_%s=on\n" % n.upper().replace("-", "_") for n in names))

    def run_it(self, *args):
        r = subprocess.run([sys.executable, "-I", TOOL, *args], input=ALERTS, env=self.env, capture_output=True, text=True, timeout=60)
        folder, files = os.path.join(self.d, "notify-state"), ""
        for path in [os.path.join(self.d, "outbound.jsonl")] + [os.path.join(folder, n) for n in (os.listdir(folder) if os.path.isdir(folder) else [])]:
            if os.path.exists(path):
                with open(path, encoding="utf-8") as f:
                    files += f.read()
        for token in TOKENS:    # in no output, record or state file, whatever the outcome
            self.assertNotIn(token, r.stdout + r.stderr + files)
        return r

    def test_off_by_default_and_offline(self):
        for args in ((), ("--ping", "ok"), ("--test",)):
            self.assertEqual(self.run_it(*args).returncode, 0)
        self.on(*CHAT + PINGS)
        self.env["VORWATCH_OFFLINE"] = "true"
        self.run_it()
        self.run_it("--ping", "ok")
        self.assertEqual(Stand.seen, [])

    def test_messages(self):
        self.on(*CHAT + PINGS)
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(Stand.seen), 4, "alerts send no ping")
        gotify, mattermost, matrix, zulip = Stand.seen
        self.assertEqual((gotify[0], gotify[1], gotify[2]["X-Gotify-Key"]), ("POST", "/message", GOTIFY))
        g = json.loads(gotify[3])
        self.assertEqual((g["priority"], g["title"]), (8, "Vorwatch on web1"))
        self.assertEqual((mattermost[0], mattermost[1]), ("POST", "/hooks/" + HOOK))
        self.assertEqual((matrix[0], matrix[2]["Authorization"]), ("PUT", "Bearer " + MATRIX))
        self.assertRegex(matrix[1], r"^/_matrix/client/v3/rooms/%21roomx%3Aexample\.org/send/m\.room\.message/[0-9a-f]{32}$")
        m = json.loads(matrix[3])
        self.assertEqual((m["msgtype"], m["m.mentions"]), ("m.text", {}))
        self.assertEqual((zulip[0], zulip[1], zulip[2]["Content-Type"]),
                         ("POST", "/api/v1/messages", "application/x-www-form-urlencoded"))
        self.assertEqual(base64.b64decode(zulip[2]["Authorization"].split()[1]).decode(), "bot@example.org:" + ZULIP)
        z = dict(urllib.parse.parse_qsl(zulip[3]))
        self.assertEqual((z["type"], z["to"], z["topic"]), ("stream", "ops", "Vorwatch"))
        for text in (g["message"], json.loads(mattermost[3])["text"], m["body"], z["content"]):
            self.assertIn("Critical file hash changed", text)
            for leak in ("sshd_config", "bob@corp.com", "10.1.2.3", "hunter2abc", "evil.example", "](", "minor"):
                self.assertNotIn(leak, text)
        for text in (json.loads(mattermost[3])["text"], m["body"], z["content"]):
            for mention in ("@all", "@**", "<!"):
                self.assertNotIn(mention, text)

    def test_pings(self):
        self.on(*PINGS)
        self.assertEqual(self.run_it("--ping", "ok").returncode, 0)
        self.assertEqual(self.run_it("--ping", "fail").returncode, 0)
        self.assertEqual([(m, p, b) for m, p, _, b in Stand.seen], [
            ("GET", "/ping/" + UUID, ""), ("GET", "/api/push/%s?status=up&msg=OK" % PUSH, ""),
            ("GET", "/ping/%s/fail" % UUID, ""), ("GET", "/api/push/%s?status=down&msg=check+not+finished" % PUSH, "")])

    def test_ping_answered_but_not_counted(self):
        """a removed check and a wrong address can both answer 200"""
        self.on(*PINGS)
        for body in (b"OK (not found)", b"<html>dashboard</html>", b'{"ok":false}'):
            Stand.answer = (200, body)
            r = self.run_it("--ping", "ok")
            self.assertEqual(r.returncode, 1)
            self.assertEqual(r.stderr.count("did not count the ping"), 2, r.stderr)
        Stand.answer = None
        self.assertEqual(self.run_it("--ping", "ok").returncode, 0)
        self.assertEqual(os.listdir(os.path.join(self.d, "notify-state")), [])

    def test_no_redirect_and_errors_name_no_address(self):
        self.on(*CHAT + PINGS)
        for code in (302, 307, 401, 500):
            Stand.seen, Stand.answer = [], (code, b"")
            chat, ping = self.run_it(), self.run_it("--ping", "ok")
            self.assertEqual((chat.returncode, ping.returncode, len(Stand.seen)), (1, 1, 6))
            self.assertNotIn("/elsewhere", [p for _, p, _, _ in Stand.seen])
            self.assertEqual((chat.stderr + ping.stderr).count("failed (HTTP %d)" % code), 6)
            self.assertNotIn(self.base, chat.stderr + ping.stderr)

    def test_a_retry_keeps_the_matrix_transaction(self):
        self.on("matrix")
        self.env["VORWATCH_RETRY_WAITS"] = "0 0"
        Stand.answer = (503, b"")
        self.run_it()
        self.assertEqual((len(Stand.seen), len({p for _, p, _, _ in Stand.seen})), (3, 1))

    def test_bad_settings_send_nothing(self):
        self.on(*CHAT + PINGS)
        for channel, name, value in (
                ("gotify", "VORWATCH_GOTIFY_TOKEN", ""), ("gotify", "VORWATCH_GOTIFY_URL", self.base + "/message?token=" + GOTIFY),
                ("matrix", "VORWATCH_MATRIX_ROOM", "#alias:example.org"), ("matrix", "VORWATCH_MATRIX_URL", "http://example.invalid"),
                ("zulip", "VORWATCH_ZULIP_CHANNEL", ""), ("mattermost", "VORWATCH_MATTERMOST_WEBHOOK_URL", "http://example.invalid/hooks/" + HOOK),
                ("healthchecks", "VORWATCH_HEALTHCHECKS_URL", "http://example.invalid/" + UUID),
                ("uptime-kuma", "VORWATCH_UPTIME_KUMA_URL", self.base + "/dashboard")):
            self.on(channel)
            self.env.update(self.settings, **{name: value})
            Stand.seen = []
            r = self.run_it(*(("--ping", "ok") if channel in PINGS else ()))
            self.assertEqual((r.returncode, Stand.seen), (1, []), name)
            self.assertIn(channel + " failed (", r.stderr)

    def test_test_covers_all(self):
        self.on(*CHAT + PINGS)
        r = self.run_it("--test")
        self.assertEqual(r.returncode, 0, r.stderr)
        for name in CHAT + PINGS:
            self.assertIn(name + ": sent", r.stdout)

    def test_addresses_and_tokens_are_masked_in_text(self):
        loader = importlib.machinery.SourceFileLoader("vwc_push", os.path.join(BIN, "vorwatch-cloud"))
        cloud = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwc_push", loader))
        loader.exec_module(cloud)
        for text in ("see https://chat.example.org/hooks/" + HOOK, "curl https://hc-ping.com/" + UUID, "https://hc.example.org/ping/" + UUID,
                     "https://up.example.org/api/push/%s?status=up" % PUSH, "X-Gotify-Key: " + GOTIFY, "uses " + MATRIX):
            self.assertFalse([t for t in TOKENS if t in cloud.redact_secrets(text)], cloud.redact_secrets(text))
        for text in ("src/hooks/useSomething.ts changed", "https://api.example.org/api/push/notifications", "/srv/app/hooks/post-receive",
                     "GET /ping/health"):
            self.assertEqual(cloud.redact_secrets(text), text)

    @unittest.skipIf(os.name == "nt", "needs a POSIX shell")
    def test_the_check_script_pings(self):
        """notify_ping of bin/vorwatch with the settings only in vorwatch.conf, and the words of 'vorwatch status'"""
        self.on(*PINGS)
        script = os.path.join(BIN, "vorwatch")
        conf = os.path.join(self.d, "vorwatch.conf")
        with open(conf, "w") as f:
            f.write("VORWATCH_HEALTHCHECKS_URL=%s\nVORWATCH_UPTIME_KUMA_URL=%s\n" % (
                self.settings["VORWATCH_HEALTHCHECKS_URL"], self.settings["VORWATCH_UPTIME_KUMA_URL"].split("?")[0]))
        os.chmod(conf, 0o600)
        env = {k: v for k, v in self.env.items() if k not in self.settings}
        env.update(VORWATCH_CONFIG=conf, VORWATCH_RETRY_WAITS="", HOME=self.d)

        def shell(code):
            load = 'eval "$(sed \'/^case "${1:-help}" in$/,$d\' "$0")"; _SELF_DIR="%s"; ' % BIN
            return subprocess.run(["bash", "-c", load + code, script], env=env, capture_output=True, text=True, timeout=120)
        r = shell("notify_ping ok; notify_ping fail")
        self.assertEqual([p.split("&")[0] for _, p, _, _ in Stand.seen], [
            "/ping/" + UUID, "/api/push/%s?status=up" % PUSH, "/ping/%s/fail" % UUID, "/api/push/%s?status=down" % PUSH], r.stderr)
        Stand.answer = (404, b"")
        r = shell("notify_ping ok; cmd_status")
        self.assertIn("Check ping not delivered by healthchecks", r.stdout)
        self.assertNotIn(UUID, r.stdout + r.stderr)
        with open(script, encoding="utf-8") as f:
            check = f.read().split("\ncmd_check() {", 1)[1].split("\n}\n", 1)[0]
        self.assertRegex(check, r"notify_ping fail\n\s+return 2")
        self.assertRegex(check, r'touch "\$DIR/last-check"[^\n]*\n\s+notify_ping ok')


if __name__ == "__main__":
    unittest.main()
