#!/usr/bin/env python3
"""what root runs, environment files open to all, notes tracked in a site's repository, git credentials, download history."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


app = load("vorwatch-appscan")


def owners(users=(), modes=()):
    """a stat() where named files belong to uid 1000 or carry a mode; everything else is root's, 755"""
    def st(path):
        p = path.replace(os.sep, "/")
        uid = 1000 if any(p.endswith(u) for u in users) else 0
        mode = next((m for end, m in modes if p.endswith(end)), 0o755)
        kind = 0o040000 if os.path.isdir(path) else 0o100000
        return os.stat_result((kind | mode, 0, 0, 1, uid, 0, 0, 0, 0, 0))
    return st


def index(names, version=2):
    out = b"DIRC" + version.to_bytes(4, "big") + len(names).to_bytes(4, "big")
    last = b""
    for name in names:
        raw = name.encode()
        head = bytes(60) + len(raw).to_bytes(2, "big")
        if version == 4:
            keep = len(os.path.commonprefix([last, raw]))
            out += head + bytes([len(last) - keep]) + raw[keep:] + b"\0"
        else:
            out += head + raw + b"\0" * (8 - (62 + len(raw)) % 8)
        last = raw
    return out


class Host(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name

    def write(self, rel, text="x\n"):
        path = os.path.join(self.root, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(text if isinstance(text, bytes) else text.encode())
        return path

    def scan(self):
        return app.Scan(20, 1000, self.root)

    def test_commands_keep_programs_and_scripts_only(self):
        self.assertEqual(app.commands_in("cd /srv/a && /usr/bin/node job.js >> /var/log/x.log 2>&1"), ["/usr/bin/node", "/srv/a/job.js"])
        self.assertEqual(app.commands_in("/usr/bin/flock -n /run/a.lock /opt/b/run.sh /home/u/data"), ["/usr/bin/flock", "/opt/b/run.sh"][1:])
        self.assertEqual(app.commands_in("su deploy -c /home/deploy/x.sh"), [])
        self.assertEqual(app.commands_in("test -x /usr/sbin/a && /usr/sbin/a"), ["/usr/sbin/a"])

    def test_root_runs_a_file_another_account_can_change(self):
        self.write("etc/passwd", "root:x:0:0::/root:/bin/sh\ndev:x:1000:1000::/home/dev:/bin/sh\n")
        self.write("etc/crontab", "PATH=/usr/bin:/home/dev/bin\n* * * * * root /home/dev/job.sh\n* * * * * dev /home/dev/own.sh\n")
        self.write("etc/systemd/system/a.service", "[Service]\nExecStart=/usr/bin/node /srv/api/server.js\n")
        self.write("etc/systemd/system/multi-user.target.wants/a.service")
        self.write("etc/systemd/system/b.service", "[Service]\nUser=dev\nExecStart=/home/dev/b.sh\n")
        self.write("etc/systemd/system/multi-user.target.wants/b.service")
        for rel in ("home/dev/job.sh", "home/dev/own.sh", "home/dev/b.sh", "home/dev/bin/tool", "usr/bin/node", "srv/api/server.js"):
            self.write(rel)
        s = self.scan()
        app.check_root_runs(s, st=owners(users=("/home/dev", "/home/dev/job.sh", "/home/dev/own.sh", "/home/dev/b.sh", "/home/dev/bin", "/srv/api/server.js")))
        got = {f[2]: f for f in s.finds}
        self.assertEqual(sorted(got), ["/home/dev/bin", "/home/dev/job.sh", "/srv/api/server.js"])
        self.assertEqual(got["/home/dev/job.sh"][1], "HIGH")
        self.assertIn("dev can change it", got["/home/dev/job.sh"][3])
        self.assertIn("root's PATH", got["/home/dev/bin"][3])
        for f in s.finds:
            self.assertNotEqual(app.advice(f[3])[1], "review the file")

    def test_an_account_that_has_sudo_is_medium_and_root_owned_is_quiet(self):
        self.write("etc/passwd", "dev:x:1000:1000::/home/dev:/bin/sh\n")
        self.write("etc/group", "sudo:x:27:dev\n")
        self.write("etc/cron.d/j", "0 1 * * * root /opt/j/run.sh\n")
        self.write("opt/j/run.sh")
        s = self.scan()
        app.check_root_runs(s, st=owners(users=("/run.sh",)))
        self.assertEqual([f[1] for f in s.finds], ["MEDIUM"])
        quiet = self.scan()
        app.check_root_runs(quiet, st=owners())
        self.assertEqual(quiet.finds, [])
        sticky = self.scan()
        app.check_root_runs(sticky, st=owners(modes=(("/opt", 0o1777),)))
        self.assertEqual(sticky.finds, [])
        open_ = self.scan()
        app.check_root_runs(open_, st=owners(modes=(("/opt/j", 0o777),)))
        self.assertIn("any account", open_.finds[0][3])

    def test_environment_file_open_to_all(self):
        secret = self.write("app/.env", "API_TOKEN=abc\n")
        self.write("app/.env.example", "API_TOKEN=abc\n")
        self.write("plain/.env", "PORT=1\n")
        for mode, n in ((0o644, 1), (0o640, 0)):
            s = app.Scan(20, 1000)
            app.check_env_modes(s, [self.root], st=owners(modes=(("/.env", mode), ("/.env.example", mode))))
            self.assertEqual([f[2] for f in s.finds], [secret] * n)
        s = app.Scan(20, 1000)
        app.check_env_modes(s, [self.root], st=owners(modes=(("/app", 0o700),)))
        self.assertEqual(s.finds, [])

    def test_token_files_open_to_all(self):
        bad = [self.write("u/.npmrc", "//r.invalid/:_authToken=abc\n"), self.write("u/.netrc", "machine h login a password b\n"),
               self.write("u/.git-credentials", "https://u:pw@host\n")]
        self.write("v/.npmrc", "registry=https://r.invalid/\n")
        self.write("v/.netrc", "machine h login a\n")
        s = app.Scan(20, 1000)
        app.check_env_modes(s, [self.root], st=owners(modes=tuple((n, 0o644) for n in (".npmrc", ".netrc", ".git-credentials"))))
        self.assertEqual(sorted(f[2] for f in s.finds), sorted(bad))
        self.assertNotEqual(app.advice(s.finds[0][3])[1], "review the file")

    def test_notes_tracked_in_a_site_repository(self):
        for version in (2, 4):
            names = ["site/strategy_plan.md", "site/index.html", "site/notes.html", "site/roadmap.docx", "src/todo.txt", "site/README.md"]
            self.write(".git/index", index(names, version))
            self.assertEqual(app.index_names(index(names, version)), names)
            self.write("site/index.html")
            s = app.Scan(20, 1000)
            app.check_tracked_notes(s, [os.path.join(self.root, "site")])
            self.assertEqual(sorted(os.path.basename(f[2]) for f in s.finds), ["roadmap.docx", "strategy_plan.md"])
            self.assertTrue(all("not on disk now" in f[3] for f in s.finds))
        self.assertEqual(app.index_names(b"nonsense"), [])

    def test_missing_values_in_code_nothing_runs_are_extra(self):
        class Live:
            def __init__(self, level):
                self.said = level

            def level(self, folder):
                return self.said, "why"
        for level, tier in (("dormant", "extra"), ("public", "default"), ("local", "default"), ("unknown", "default")):
            s = app.Scan(20, 1000)
            s.find("env", "HIGH", "/srv/a", "API_TOKEN is read with no fallback and nothing sets it", folder="/srv/a")
            s.find("code", "HIGH", "/srv/a/x.js:1", "a mistake", folder="/srv/a")
            app.apply_context(s, Live(level), None, False, False)
            self.assertEqual([app.tier_of(s, f, {"/srv/a/x.js": [""]}) for f in s.finds], [tier, "default"], level)

    def test_git_credentials(self):
        yes = ("url = https://u:pw@host/a.git", "url = https://x-access-token:abc@host/a.git", "url = https://ghp_abc@host/a.git",
               "url = https://0123456789abcdef0123@host/a.git", "url = ssh://u:pw@host/a", "extraheader = AUTHORIZATION: basic x")
        no = ("url = https://someone:@host/a.git", "url = https://someone@host/a.git", "url = https://first.last-name@host/a.git", "url = git@host:a.git",
              "url = ssh://git@host/a.git", "url = https://host/a.git")
        self.assertEqual([t for t in yes if not app.GIT_CRED.search(t)], [])
        self.assertEqual([t for t in no if app.GIT_CRED.search(t)], [])

    def test_submodule_config_is_read(self):
        self.write("r/.git/config", "url = git@host:a.git\n")
        sub = self.write("r/.git/modules/lib/config", "url = https://u:pw@host/a.git\n")
        s = app.Scan(20, 1000)
        app.check_git(s, [self.root])
        self.assertEqual([f[2] for f in s.finds], [sub])

    def test_downloads_say_how_many_succeeded_and_when(self):
        log = self.write("var/log/nginx/access.log", "".join(
            '203.0.113.9 - - [%s/Dec/2026:10:00:00 +0000] "GET /a.zip HTTP/1.1" %s 5\n' % row for row in (("01", 200), ("03", 200), ("09", 404))))
        web = app.context.Web(self.root)
        text = app.context.tried(web, {"k": (r"^/a\.zip$", None)})["k"]
        self.assertIn("3 request(s)", text)
        self.assertIn("2 SUCCEEDED (2xx), last on 2026-12-03", text)
        self.assertNotIn("203.0.113", text)


if __name__ == "__main__":
    unittest.main()
