"""python test_integrations.py - local fake servers and temporary folders only; no outside calls.
Tools that are not installed (bash, WSL tools, PyYAML) make their tests skip, not pass."""
import glob
import hashlib
import http.server
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
INTEG = os.path.dirname(HERE)
BIN = os.path.join(INTEG, "..", "bin")
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(INTEG, "monitoring"))
import vorwatch_state  # noqa: E402

try:
    import yaml
except ImportError:
    yaml = None

# on Windows "bash" on PATH may be the WSL launcher, so prefer Git's
BASH = shutil.which("bash")
if os.name == "nt":
    d, BASH = os.path.dirname(shutil.which("git") or ""), None
    for _ in range(3):   # git.exe is in cmd\\, bin\\ or mingw64\\bin\\
        d = os.path.dirname(d)
        if d and os.path.isfile(os.path.join(d, "bin", "bash.exe")):
            BASH = os.path.join(d, "bin", "bash.exe")
            break


def wsl():
    if os.name != "nt" or not shutil.which("wsl"):
        return False
    try:
        return subprocess.run(["wsl", "-e", "true"], capture_output=True, timeout=60).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


LINUX = os.name != "nt" or wsl()


def posix(path):
    return path.replace("\\", "/")


def lpath(path):
    path = os.path.abspath(path)
    if os.name != "nt":
        return path
    drive, rest = os.path.splitdrive(path)
    return "/mnt/%s%s" % (drive[0].lower(), posix(rest))


def text(*parts):
    with open(os.path.join(INTEG, *parts), encoding="utf-8") as f:
        return f.read()


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="vwint-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def put(self, name, data):
        path = os.path.join(self.tmp, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(data)
        return path


class Monitoring(Tmp):
    def log(self, *messages, age=60):
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - age))
        self.put("alerts.log", "".join("[%s UTC] ALERT: %s\n" % (stamp, m) for m in messages))

    def run_tool(self, name, *args, folder=None):
        return subprocess.run([sys.executable, os.path.join(INTEG, "monitoring", name), "--dir", folder or self.tmp, *args],
                              capture_output=True, text=True, timeout=60)

    def test_exit_codes(self):
        self.put("baseline.txt", "x\n")
        self.assertEqual(self.run_tool("vorwatch-check").returncode, 3)      # never checked
        self.put("last-check", "")
        self.assertEqual(self.run_tool("vorwatch-check").returncode, 0)
        self.log("HEALTH-WATCH: disk")
        self.assertEqual(self.run_tool("vorwatch-check").returncode, 1)
        self.log("Critical file hash changed: /etc/secretname")
        r = self.run_tool("vorwatch-check")
        self.assertEqual(r.returncode, 2)
        self.assertIn("| alerts=1;1;;0 urgent=1;;1;0", r.stdout)
        self.assertNotIn("secretname", r.stdout)
        self.assertEqual(self.run_tool("vorwatch-check", "--value", "file_integrity").stdout.strip(), "1")
        self.assertEqual(self.run_tool("vorwatch-check", "--nonsense").returncode, 3)
        self.assertEqual(self.run_tool("vorwatch-check", folder=os.path.join(self.tmp, "none")).returncode, 3)

    def test_stale_and_window(self):
        self.put("baseline.txt", "x\n")
        self.log("HEALTH-WATCH: old", age=3 * 86400)
        os.utime(self.put("last-check", ""), (time.time() - 7200,) * 2)
        r = self.run_tool("vorwatch-check")
        self.assertEqual(r.returncode, 1)
        self.assertIn("minutes ago", r.stdout)
        self.assertEqual(sum(vorwatch_state.read(self.tmp)["counts"].values()), 0)

    def test_data_dir_matches_installer(self):
        conf = self.put("v.conf", 'VORWATCH_DIR="/srv/vw"\n')
        os.chmod(conf, 0o600)
        old = dict(os.environ)
        try:
            os.environ.pop("VORWATCH_DIR", None)
            os.environ["VORWATCH_CONFIG"] = conf
            self.assertEqual(vorwatch_state.data_dir(), "/srv/vw")
            self.assertEqual(vorwatch_state.data_dir("/x"), "/x")
            os.environ.update(VORWATCH_CONFIG=conf + ".none", HOME=self.tmp, USERPROFILE=self.tmp)
            os.mkdir(os.path.join(self.tmp, ".vorwatch"))
            self.assertEqual(vorwatch_state.data_dir(), os.path.expanduser("~/.vorwatch"))
        finally:
            os.environ.clear()
            os.environ.update(old)

    def test_exporter(self):
        self.log('KNOWN-BAD IP 10.9.8.7 "x"', "made up line")
        out = os.path.join(self.tmp, "v.prom")
        self.assertEqual(self.run_tool("vorwatch-exporter", "--out", out).returncode, 0)
        with open(out, encoding="utf-8") as f:
            body = f.read()
        self.assertIn('vorwatch_alerts{kind="known_bad_ssh",urgent="true"} 1\n', body)
        self.assertIn('vorwatch_alerts{kind="other",urgent="false"} 1\n', body)
        self.assertNotIn("10.9.8.7", body)
        for line in body.splitlines():
            self.assertRegex(line, r'^(# (HELP|TYPE) \w+ .+|\w+(\{(\w+="\w+",?)+\})? \d+)$')
        self.assertEqual([n for n in os.listdir(self.tmp) if n.startswith(".vorwatch.")], [])

    def test_dashboard(self):
        d = json.loads(text("monitoring", "grafana-dashboard.json"))
        exporter = text("monitoring", "vorwatch-exporter")
        for panel in d["panels"]:
            for target in panel["targets"]:
                for name in re.findall(r"vorwatch_\w+", target["expr"]):
                    self.assertIn('"%s"' % name, exporter)


class Fake(http.server.BaseHTTPRequestHandler):
    seen, code = [], 200

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Fake.seen.append((self.path, self.headers.get("Authorization"), body))
        self.send_response(Fake.code)
        if Fake.code == 302:
            self.send_header("Location", "http://127.0.0.1:1/")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


class Notify(Tmp):
    SECRET = "s3cr3tpath"
    ALERTS = ("Critical file hash changed /etc/ssh/sshd_config by bob@corp.com from 10.1.2.3 password=hunter2abc "
              "@everyone [click](http://evil.example/x)\nHEALTH-WATCH: minor\n")

    def setUp(self):
        super().setUp()
        Fake.seen, Fake.code = [], 200
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fake)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        base = "http://127.0.0.1:%d" % self.server.server_port
        env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
        env.update(VORWATCH_CLOUD_CONF=os.path.join(self.tmp, "cloud.conf"), VORWATCH_DIR=self.tmp,
                   VORWATCH_RETRY_WAITS="",   # no waiting between tries: a failing server is the point of one test
                   VORWATCH_CONFIG=os.path.join(self.tmp, "none.conf"), VORWATCH_BIN=BIN,
                   VORWATCH_DISCORD_WEBHOOK_URL=base + "/discord/" + self.SECRET,
                   VORWATCH_TEAMS_WEBHOOK_URL=base + "/teams/" + self.SECRET,
                   VORWATCH_NTFY_URL=base + "/mytopic", VORWATCH_NTFY_TOKEN="ntfytoken99",
                   VORWATCH_PAGERDUTY_ROUTING_KEY="k" * 32, VORWATCH_PAGERDUTY_URL=base + "/pd")
        self.env = env

    def run_it(self, *args):
        return subprocess.run([sys.executable, os.path.join(INTEG, "notify", "vorwatch-notify-chat"), *args],
                              input=self.ALERTS, env=self.env, capture_output=True, text=True, timeout=60)

    def all_on(self):
        for name in ("discord", "teams", "ntfy", "pagerduty"):
            self.assertEqual(self.run_it("on", name).returncode, 0)

    def test_off_by_default_and_offline(self):
        self.assertEqual(self.run_it().returncode, 0)
        self.assertEqual(Fake.seen, [])
        self.all_on()
        self.env["VORWATCH_OFFLINE"] = "true"
        self.run_it()
        self.assertEqual(Fake.seen, [])

    def test_payloads_redacted_and_ledgered(self):
        self.all_on()
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        got = {p.split("/")[1]: (auth, body) for p, auth, body in Fake.seen}
        self.assertEqual(sorted(got), ["", "discord", "pd", "teams"])
        sent = json.dumps([b for _, _, b in Fake.seen])
        for leak in ("sshd_config", "bob@corp.com", "10.1.2.3", "hunter2abc", "evil.example", "](", "minor"):
            self.assertNotIn(leak, sent)
        self.assertEqual(got["discord"][1]["allowed_mentions"], {"parse": []})
        card = got["teams"][1]["attachments"][0]
        self.assertEqual(card["contentType"], "application/vnd.microsoft.card.adaptive")
        self.assertEqual(card["content"]["type"], "AdaptiveCard")
        self.assertEqual((got[""][0], got[""][1]["topic"], got[""][1]["priority"]), ("Bearer ntfytoken99", "mytopic", 4))
        pd = got["pd"][1]
        self.assertEqual((pd["event_action"], pd["payload"]["severity"], pd["payload"]["source"]), ("trigger", "critical", "server"))
        with open(os.path.join(self.tmp, "outbound.jsonl"), encoding="utf-8") as f:
            ledger = f.read()
        self.assertEqual(ledger.count("\n"), 4)
        for leak in (self.SECRET, "mytopic", "k" * 32, "ntfytoken99"):
            self.assertNotIn(leak, ledger)

    def test_failure_hides_address_and_no_redirect(self):
        self.all_on()
        for code in (500, 302):
            Fake.seen, Fake.code = [], code
            r = self.run_it()
            self.assertEqual((r.returncode, len(Fake.seen)), (1, 4))
            self.assertNotIn(self.SECRET, r.stdout + r.stderr)

    def test_plain_http_and_other_pagerduty_host_refused(self):
        self.all_on()
        self.env["VORWATCH_DISCORD_WEBHOOK_URL"] = "http://example.invalid/x"
        self.env["VORWATCH_PAGERDUTY_URL"] = "https://example.invalid/x"
        r = self.run_it()
        self.assertIn("discord failed (ValueError)", r.stderr)
        self.assertIn("pagerduty failed (the routing key must be", r.stderr)


@unittest.skipUnless(BASH, "no bash")
class Scripts(Tmp):
    def bash(self, *args, **env):
        return subprocess.run([BASH, *args], capture_output=True, text=True, timeout=300,
                              env=dict(os.environ, **env), cwd=self.tmp)

    def script(self, *parts):
        return posix(os.path.join(INTEG, *parts))

    def test_syntax(self):
        for name in ("github-action/run.sh", "installer/vorwatch-get.sh", "installer/make-package.sh",
                     "packaging/stage.sh", "packaging/build-deb.sh", "packaging/build-rpm.sh"):
            r = self.bash("-n", self.script(name))
            self.assertEqual(r.returncode, 0, name + r.stderr)

    def test_action_step(self):
        self.put("repo/app.py", "import os\nfrom flask import request\nos.system(request.args['c'])\n")
        out = self.put("gh-output", "")
        r = self.bash(self.script("github-action", "run.sh"), VW_PATH="repo", VW_OUT="rep", VW_PYTHON=posix(sys.executable),
                      GITHUB_OUTPUT=posix(out), VORWATCH_OFFLINE="true", VORWATCH_DIR=os.path.join(self.tmp, "state"))
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)   # a HIGH finding fails the job
        with open(out, encoding="utf-8") as f:
            self.assertIn("sarif=rep/vorwatch.sarif", f.read())
        with open(os.path.join(self.tmp, "rep", "vorwatch.sarif"), encoding="utf-8") as f:
            self.assertEqual(json.load(f)["version"], "2.1.0")

    def get(self, archive, sha, dest):
        return self.bash(self.script("installer", "vorwatch-get.sh"), "--file", os.path.basename(archive),
                         "--sha256", sha, "--unpack-only", dest)

    def sha(self, path):
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()

    def test_installer(self):
        r = self.bash(self.script("installer", "make-package.sh"), ".")
        self.assertEqual(r.returncode, 0, r.stderr)
        name = [n for n in os.listdir(self.tmp) if n.endswith(".tgz")][0]
        archive = os.path.join(self.tmp, name)
        dest = os.path.join(self.tmp, "u")
        bad = self.get(archive, "0" * 64, "u")
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("does not match", bad.stderr)
        self.assertFalse(os.path.exists(dest))
        good = self.get(archive, self.sha(archive).upper(), "u")
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertTrue(os.path.isfile(os.path.join(dest, "bin", "vorwatch")))
        # everything install.sh reads must be in the package, or the install stops half way
        with open(os.path.join(dest, "install.sh"), encoding="utf-8") as f:
            needed = set(re.findall(r'"\$SCRIPT_DIR"?/((?!vorwatch-ui|parity|tests)[\w./*-]+)', f.read()))
        self.assertIn("SPEC-ATTRIBUTION.txt", needed)
        for name in needed:
            self.assertTrue(glob.glob(os.path.join(dest, *name.split("/"))), name)

    def test_shared_files_in_packages_and_ansible(self):
        tasks = text("ansible", "roles", "vorwatch", "tasks", "main.yml")
        stage = text("packaging", "stage.sh")
        for name in ("ci-templates", "checks-examples", "rules", "SPEC-ATTRIBUTION.txt", "vorwatch_state.py"):
            self.assertIn(name, tasks)
            self.assertIn(name, stage)
        with open(os.path.join(INTEG, "..", "bin", "vorwatch_state.py"), encoding="utf-8") as f:
            self.assertEqual(text("monitoring", "vorwatch_state.py"), f.read())

    def test_installer_refuses_unsafe_archives_and_http(self):
        for label in ("path", "link"):
            member = tarfile.TarInfo("../evil" if label == "path" else "package/l")
            if label == "link":
                member.type, member.linkname = tarfile.SYMTYPE, "/etc/passwd"
            path = os.path.join(self.tmp, label + ".tgz")
            with tarfile.open(path, "w:gz") as t:
                t.addfile(member, io.BytesIO(b""))
            r = self.get(path, self.sha(path), "u" + label)
            self.assertIn("unsafe paths" if label == "path" else "links or special", r.stderr)
            self.assertFalse(os.path.exists(os.path.join(self.tmp, "u" + label)))
        r = self.bash(self.script("installer", "vorwatch-get.sh"), "--url", "http://x/y", "--sha256", "0" * 64,
                      "--unpack-only", "z")
        self.assertIn("only https", r.stderr)


@unittest.skipUnless(yaml, "no PyYAML")
class Yaml(unittest.TestCase):
    def load(self, *parts):
        return list(yaml.safe_load_all(text(*parts)))

    def test_all_parse(self):
        action = self.load("github-action", "action.yml")[0]
        self.assertTrue(all("shell" in s for s in action["runs"]["steps"] if "run" in s))
        self.assertFalse(any("${{" in s.get("run", "") for s in action["runs"]["steps"]))
        for s in action["runs"]["steps"]:
            if "uses" in s:
                self.assertRegex(s["uses"], r"@[0-9a-f]{40}$", "actions must be pinned to a commit")
        spec, job = self.load("gitlab-component", "templates", "vorwatch.yml")
        for name in re.findall(r"\$\[\[ inputs\.([\w-]+) \]\]", text("gitlab-component", "templates", "vorwatch.yml")):
            self.assertIn(name, spec["spec"]["inputs"])
        self.assertIn("vorwatch", job)
        service = self.load("docker", "compose.yaml")[0]["services"]["scan"]
        self.assertEqual((service["network_mode"], service["read_only"], service["cap_drop"]), ("none", True, ["ALL"]))
        self.assertTrue(service["volumes"][0]["read_only"])
        for parts in (("ansible", "site.yml"), ("ansible", "roles", "vorwatch", "tasks", "main.yml"),
                      ("ansible", "roles", "vorwatch", "defaults", "main.yml"), ("cloud-init", "vorwatch.yaml")):
            self.load(*parts)


@unittest.skipUnless(LINUX, "no Linux or WSL")
class Linux(unittest.TestCase):
    """builds and checks in a temporary folder on Linux; installs nothing"""

    def check(self, script):
        script = "set -eu\nI='%s'\nT=$(mktemp -d)\ntrap 'rm -rf \"$T\"' EXIT\n%s\n" % (lpath(INTEG), script)
        cmd = ["bash", "-s"] if os.name != "nt" else ["wsl", "-e", "bash", "-s"]
        r = subprocess.run(cmd, input=script.encode(), capture_output=True, timeout=300)
        out = (r.stdout + r.stderr).decode("utf-8", "replace")
        if r.returncode == 42:
            self.skipTest("tool not installed")
        self.assertEqual(r.returncode, 0, out)
        return out

    def test_deb(self):
        out = self.check("command -v dpkg-deb >/dev/null || exit 42\nbash $I/packaging/build-deb.sh $T/o >/dev/null\n"
                         "dpkg-deb -I $T/o/*.deb; dpkg-deb -c $T/o/*.deb\ndpkg-deb -x $T/o/*.deb $T/x\n"
                         "VORWATCH_CONFIG=$T/none VORWATCH_DIR=$T/d $T/x/usr/bin/vorwatch version")
        self.assertRegex(out, r"-rw------- root/root .* \./etc/vorwatch/vorwatch\.conf")
        self.assertRegex(out, r"-rwxr-xr-x root/root .* \./usr/bin/vorwatch\n")
        self.assertIn("0.17.0", out)

    def test_rpm_spec(self):
        self.check("bash $I/packaging/build-rpm.sh $T/o --spec-only >/dev/null\ngrep -q '^Version: *0' $T/o/vorwatch.spec\n"
                   "test -x $T/o/tree/usr/bin/vorwatch")

    def test_systemd(self):
        self.check("command -v systemd-analyze >/dev/null || exit 42\nmkdir $T/u\ncp $I/systemd/* $T/u/\nchmod 644 $T/u/*\n"
                   "sed -i 's|/usr/bin/vorwatch |/bin/true |' $T/u/*.service\nsystemd-analyze verify $T/u/* >$T/log 2>&1 || { cat $T/log; exit 1; }\n"
                   "if grep -i vorwatch $T/log; then exit 1; fi")

    def test_logrotate(self):
        self.check("L=$(command -v logrotate || echo /usr/sbin/logrotate); [ -x $L ] || exit 42\n"
                   "sed \"s|/var/lib/vorwatch|$T|\" $I/logrotate/vorwatch > $T/c; chmod 644 $T/c; echo x > $T/alerts.log\n"
                   "$L -f -s $T/state $T/c\ntest -f $T/alerts.log.1.gz")

    def test_cloud_init(self):
        self.check("command -v cloud-init >/dev/null || exit 42\ncloud-init schema --config-file $I/cloud-init/vorwatch.yaml")


if __name__ == "__main__":
    unittest.main()
