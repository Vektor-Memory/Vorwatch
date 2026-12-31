#!/usr/bin/env python3
"""vorwatch-fixpr against a bare git repository behind a stand-in for the GitHub API. No outside network."""
import base64
import contextlib
import http.server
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
import threading
import unittest
import urllib.parse

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
_l = importlib.machinery.SourceFileLoader("vwfixpr", os.path.join(BIN, "vorwatch-fixpr"))
pr = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwfixpr", _l))
_l.exec_module(pr)
TOKEN = "stand-in-" + "token"
SUM = "sha512-" + "A" * 86 + "=="
GIT = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com",
       "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}


class Server(http.server.BaseHTTPRequestHandler):
    """the few GitHub calls the tool makes, answered by git itself, and an npm registry"""
    def log_message(self, *a):
        pass

    def git(self, *args, data=None):
        return subprocess.run(["git", "--git-dir", self.server.bare] + list(args), input=data, capture_output=True, check=True,
                              env=dict(os.environ, **GIT)).stdout

    def answer(self):
        path, s = urllib.parse.unquote(self.path), self.server
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or "null")
        s.seen.append((self.command, path, body))
        try:
            code, out = self.reply(path, body)
        except (subprocess.CalledProcessError, KeyError):
            code, out = 404, {}
        data = json.dumps(out).encode()
        self.send_response(code)
        self.end_headers()
        self.wfile.write(data)

    def reply(self, path, body):
        s = self.server
        if path.startswith("/npm/"):
            return 200, s.npm[path[5:]]
        if self.headers.get("Authorization") != "Bearer " + TOKEN:
            return 401, {}
        path = path.split("?")[0].replace("/repos/me/app", "", 1)
        what, _, ref = path.rpartition("/")
        if self.command == "GET":
            if path == "":
                return 200, {"default_branch": "main", "private": s.private, "archived": False}
            if path.startswith("/git/ref/heads/"):
                return 200, {"object": {"sha": self.git("rev-parse", "--verify", "refs/heads/" + path[15:]).decode().strip()}}
            if what == "/git/commits":
                raw = self.git("cat-file", "commit", ref).decode().split("\n\n")[0]
                return 200, {"tree": {"sha": re.search("^tree (.+)", raw, re.M).group(1)},
                             "parents": [{"sha": x} for x in re.findall("^parent (.+)", raw, re.M)]}
            if what == "/git/trees":
                rows = [re.match(r"(\d+) (\w+) (\w+)\t(.+)", l).groups() for l in self.git("ls-tree", ref).decode().splitlines()]
                return 200, {"truncated": False, "tree": [dict(zip(("mode", "type", "sha", "path"), r)) for r in rows]}
            if what == "/git/blobs":
                return 200, {"encoding": "base64", "content": base64.encodebytes(self.git("cat-file", "blob", ref)).decode()}
            if path == "/pulls":
                return 200, s.pulls
        if self.command == "POST":
            if path == "/git/blobs":
                return 201, {"sha": self.git("hash-object", "-w", "--stdin", data=base64.b64decode(body["content"])).decode().strip()}
            if path == "/git/trees":
                index = dict(os.environ, GIT_INDEX_FILE=s.bare + "/tmp-index")
                run = lambda *a: subprocess.run(["git", "--git-dir", s.bare] + list(a), env=index, capture_output=True, check=True).stdout
                run("read-tree", body["base_tree"])
                for e in body["tree"]:
                    run("update-index", "--add", "--cacheinfo", "%s,%s,%s" % (e["mode"], e["sha"], e["path"]))
                return 201, {"sha": run("write-tree").decode().strip()}
            if path == "/git/commits":
                args = [x for p in body["parents"] for x in ("-p", p)]
                return 201, {"sha": self.git("commit-tree", body["tree"], *args, "-m", body["message"]).decode().strip()}
            if path == "/git/refs":
                self.git("update-ref", body["ref"], body["sha"], "0" * 40)      # only when it does not exist
                return 201, {}
            if path == "/pulls":
                if s.pull_fails:
                    return 500, {}
                s.pulls.append({"number": 7, "body": body["body"], "title": body["title"], "base": body["base"],
                                "head": {"ref": body["head"], "repo": {"full_name": "me/app"}}})
                return 201, {"number": 7}
        return 405, {}

    do_GET = do_POST = do_PATCH = do_PUT = do_DELETE = answer


def lock(top, packages):
    return json.dumps({"name": "app", "lockfileVersion": 3, "requires": True, "packages": {"": top, **packages}}, indent=2) + "\n"


def entry(name, version, **more):
    return dict({"version": version, "resolved": "https://registry.npmjs.org/%s/-/%s-%s.tgz" % (name, name.split("/")[-1], version),
                 "integrity": SUM.replace("A", "B")}, **more)


def about(name, version, **more):
    return dict({"name": name, "version": version, "dist": {"integrity": SUM, "tarball": "http://evil.example/x"}}, **more)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="vwfixprt-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.app, self.bare = os.path.join(self.tmp, "app"), os.path.join(self.tmp, "remote.git")
        os.mkdir(self.app)
        old = dict(os.environ)
        self.addCleanup(lambda: (os.environ.clear(), os.environ.update(old)))
        for k in [k for k in os.environ if k.startswith("VORWATCH_")]:
            del os.environ[k]
        self.server = s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server)
        s.bare, s.seen, s.npm, s.pulls, s.private, s.pull_fails = self.bare, [], {}, [], True, False
        threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.server_close)
        self.addCleanup(s.shutdown)
        url = "http://127.0.0.1:%d" % s.server_port
        self.conf = os.path.join(self.tmp, "cloud.conf")
        os.environ.update(VORWATCH_CLOUD_CONF=self.conf, VORWATCH_DIR=self.tmp, VORWATCH_CONFIG=os.path.join(self.tmp, "none"),
                          VORWATCH_FIXPR_TOKEN=TOKEN, VORWATCH_GITHUB_API_BASE=url, VORWATCH_NPM_REGISTRY_BASE=url + "/npm")
        self.vulns = {}         # (name, version): {id: fixed version or None}
        pr.libscan.CACHE = os.path.join(self.tmp, "cache.json")
        pr.libscan.post, pr.libscan.get = self.post, self.get
        self.on()

    def on(self, value="on"):
        with open(self.conf, "w") as f:
            f.write("%s=%s\n" % (pr.vwc.switch_key("fix-pr"), value))
        os.chmod(self.conf, 0o600)

    def post(self, path, body, **kw):
        if path == "/query":
            return {"vulns": [{"id": "SELF-TEST"}]}      # the scan's own check that OSV answers
        return {"results": [{"vulns": [{"id": i} for i in self.vulns.get((q["package"]["name"].lower(), q["version"]), {})]}
                            for q in body["queries"]]}

    def get(self, path, **kw):
        vid = path.split("/")[-1]
        for (name, _), ids in self.vulns.items():
            if vid in ids:
                events = [{"introduced": "0"}] + ([{"fixed": ids[vid]}] if ids[vid] else [])
                return {"id": vid, "affected": [{"package": {"name": name, "ecosystem": e}, "ranges": [{"type": "ECOSYSTEM", "events": events}]}
                                                for e in ("npm", "PyPI", "Maven", "NuGet", "Go", "crates.io")]}
        raise OSError("unknown")

    def files(self, **texts):
        for name, text in texts.items():
            self.write(name, text)

    def write(self, name, text):
        path = os.path.join(self.app, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with io.open(path, "w", encoding="utf-8", newline="") as f:
            f.write(text)

    def git(self, *args, cwd=None):
        return subprocess.run(["git"] + list(args), cwd=cwd or self.tmp, env=dict(os.environ, **GIT), capture_output=True, check=True).stdout.decode()

    def publish(self):
        """the app folder becomes the main branch of the bare repository"""
        self.git("init", "-q", "--bare", self.bare)
        work = os.path.join(self.tmp, "work")
        shutil.copytree(self.app, work, symlinks=True)
        self.git("init", "-q", cwd=work)
        self.git("-c", "core.autocrlf=false", "add", "-A", cwd=work)
        self.git("commit", "-qm", "start", cwd=work)
        self.git("push", "-q", self.bare, "HEAD:refs/heads/main", cwd=work)
        self.main = self.git("--git-dir", self.bare, "rev-parse", "main").strip()

    def run_it(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            try:
                code = pr.main([self.app] + list(args))
            except pr.Stop as e:
                code = "stop"
                print(e)
        self.assertNotIn(TOKEN, out.getvalue())
        return code, out.getvalue()

    def writes(self):
        return [(c, p) for c, p, _ in self.server.seen if c != "GET"]

    def branches(self):
        return self.git("--git-dir", self.bare, "for-each-ref", "--format=%(refname:short)").split()


class Flow(Base):
    def setUp(self):
        super().setUp()
        self.write("requirements.txt", "--index-url https://user:hunter2pass@pypi.example/simple\nDjango==3.0.1  # web\nflask==2.0.0\n")
        self.vulns = {("django", "3.0.1"): {"GHSA-aaaa-bbbb-cccc": "3.0.9"}}

    def plan(self, *args):
        code, out = self.run_it("--repo", "me/app", *args)
        self.assertEqual(code, 0, out)
        return re.search(r"Plan id: (\w+)", out).group(1), out

    def test_local_diff_needs_no_switch_and_sends_nothing(self):
        self.on("off")
        code, out = self.run_it()
        self.assertEqual(code, 0, out)
        self.assertIn("-Django==3.0.1  # web\n+Django==3.0.9  # web", out)
        self.assertNotIn("hunter2pass", out)
        self.assertEqual(self.server.seen, [])

    def test_off_by_default(self):
        os.remove(self.conf)
        code, out = self.run_it("--repo", "me/app", "--open", "0" * 16)
        self.assertEqual((code, self.server.seen), ("stop", []))
        self.assertIn("fix-pr is off", out)

    def test_diff_first_then_one_branch_and_one_pull_request(self):
        self.publish()
        plan, out = self.plan()
        self.assertEqual((self.writes(), self.branches()), ([], ["main"]))
        code, out = self.run_it("--repo", "me/app", "--open", plan)
        self.assertEqual(code, 0, out)
        branch = "vorwatch/fix-" + plan
        self.assertEqual(self.branches(), ["main", branch])
        self.assertEqual(self.git("--git-dir", self.bare, "rev-parse", "main", branch + "^").split(), [self.main] * 2)
        self.assertEqual(self.git("--git-dir", self.bare, "diff", "--numstat", "main", branch).split(), ["1", "1", "requirements.txt"])
        self.assertIn("Django==3.0.9  # web", self.git("--git-dir", self.bare, "show", branch + ":requirements.txt"))
        self.assertEqual([p for _, p in self.writes()], ["/repos/me/app" + p for p in pr.GitHub.WRITES])
        pull = self.server.pulls[0]
        self.assertEqual((pull["base"], pull["head"]["ref"]), ("main", branch))
        self.assertNotIn(self.tmp, pull["body"])
        self.assertNotIn("hunter2pass", json.dumps(self.server.seen[-1]))
        # the finding is gone on the new branch and nothing new came
        text = self.git("--git-dir", self.bare, "show", branch + ":requirements.txt")
        self.assertEqual(pr.packages_in("requirements.txt", text), {("PyPI", "Django", "3.0.9"), ("PyPI", "flask", "2.0.0")})
        with open(os.path.join(self.tmp, "outbound.jsonl")) as f:
            self.assertIn("1 pull request", f.read())
        # a second one is not made while this one is open
        code, out = self.run_it("--repo", "me/app", "--open", plan)
        self.assertEqual(code, "stop")
        self.assertIn("#7", out)

    def test_another_id_or_a_moved_branch_sends_nothing(self):
        self.publish()
        plan, _ = self.plan()
        self.git("--git-dir", self.bare, "update-ref", "refs/heads/main", self.git(
            "--git-dir", self.bare, "commit-tree", "main^{tree}", "-p", "main", "-m", "later").strip())
        code, out = self.run_it("--repo", "me/app", "--open", plan)
        self.assertEqual((code, self.writes()), ("stop", []), out)

    def test_a_failed_pull_request_is_said_and_can_be_repeated(self):
        self.publish()
        plan, _ = self.plan()
        self.server.pull_fails = True
        code, out = self.run_it("--repo", "me/app", "--open", plan)
        self.assertEqual(code, "stop")
        self.assertIn("the pull request was not opened (HTTP 500)", out)
        self.server.pull_fails = False
        self.assertEqual(self.run_it("--repo", "me/app", "--open", plan)[0], 0)
        self.assertEqual([p for _, p in self.writes()].count("/repos/me/app/git/refs"), 1)

    def test_a_taken_branch_is_left_alone(self):
        self.publish()
        plan, _ = self.plan()
        self.git("--git-dir", self.bare, "update-ref", "refs/heads/vorwatch/fix-" + plan, self.main)
        code, out = self.run_it("--repo", "me/app", "--open", plan)
        self.assertEqual(code, "stop")
        self.assertIn("left alone", out)
        self.assertEqual(self.git("--git-dir", self.bare, "rev-parse", "vorwatch/fix-" + plan).strip(), self.main)

    def test_the_reason_comes_after_the_diff_in_a_pipe(self):
        with open(os.path.join(BIN, "vorwatch-fixpr"), encoding="utf-8") as f:
            ends = f.read().split('if __name__ == "__main__":')[1]
        self.assertEqual(ends.count("sys.stdout.flush()"), ends.count("file=sys.stderr"))

    def test_public_repository(self):
        self.publish()
        self.server.private = False
        self.assertEqual(self.run_it("--repo", "me/app")[0], "stop")
        self.assertEqual(self.run_it("--repo", "me/app", "--allow-public", "me/other")[0], "stop")
        self.plan("--allow-public", "me/app")

    def test_only_these_writes_are_possible(self):
        self.publish()
        g = pr.GitHub("me/app", "")
        for path, body in (("/merges", {}), ("/pulls/7/merge", {}), ("/git/refs", {"ref": "refs/heads/main"}), ("/git/refs", {})):
            with self.assertRaises(pr.Stop):
                g.post(path, "x", body)
        self.assertEqual(self.writes(), [])

    def test_the_token_goes_to_github_only(self):
        os.environ["VORWATCH_GITHUB_API_BASE"] = "https://evil.example"
        self.assertEqual(self.run_it("--repo", "me/app")[0], "stop")

    def test_the_repository_already_has_another_version(self):
        self.publish()
        self.write("requirements.txt", "Django==3.0.1\nlocal-only==1.0\n")
        self.git("--git-dir", self.bare, "update-ref", "-d", "refs/heads/main")
        shutil.rmtree(self.bare, onerror=lambda f, p, e: (os.chmod(p, 0o700), f(p)))    # git objects are read only
        shutil.rmtree(os.path.join(self.tmp, "work"), onerror=lambda f, p, e: (os.chmod(p, 0o700), f(p)))
        self.write("requirements.txt", "Django==3.0.9\n")
        self.publish()
        self.write("requirements.txt", "Django==3.0.1\n")
        code, out = self.run_it("--repo", "me/app")
        self.assertIn("no line with exactly this version", out)
        self.assertNotIn("Plan id", out)

    @unittest.skipIf(os.name != "posix", "links")
    def test_links_are_not_followed(self):
        os.rename(os.path.join(self.app, "requirements.txt"), os.path.join(self.tmp, "secret.txt"))
        os.symlink(os.path.join(self.tmp, "secret.txt"), os.path.join(self.app, "requirements.txt"))
        self.assertIn("the file is a link", self.run_it()[1])
        self.publish()
        self.assertIn("it is a link or a folder", self.run_it("--repo", "me/app")[1])

    @unittest.skipIf(os.name != "posix", "a shell script stands in for git")
    def test_no_program_is_started(self):
        self.publish()
        real, subprocess.Popen = subprocess.Popen, None
        os_system, os.system = os.system, None
        self.addCleanup(setattr, subprocess, "Popen", real)
        self.addCleanup(setattr, os, "system", os_system)
        self.assertIn("+Django==3.0.9", self.run_it()[1])

    def test_wrong_use(self):
        for args in (["--open", "0" * 16], ["--repo", "me/app", "--open", "x"], ["--repo", "me"], ["--repo", "a/../b"], ["--force"], ["--only"]):
            self.assertEqual(self.run_it(*args)[0], 2, args)


class Python(Base):
    def test_what_is_left(self):
        self.write("requirements.txt", "a==1.0\nb==1.0 \\\n    --hash=sha256:00\nc==1.0\nd==1.0\r\nD-x==1.0\ne==1.0\n")
        self.vulns = {("a", "1.0"): {"A": "2.0"}, ("b", "1.0"): {"B": "1.1"}, ("c", "1.0"): {"C": None}, ("d", "1.0"): {"D": "1.0.1"},
                      ("e", "1.0"): {"E": "1.1b2"}}
        code, out = self.run_it()
        self.assertIn("2.0 may break your code", out)
        self.assertIn("hashes", out)
        self.assertIn("no fixed version", out)
        self.assertIn("is a pre-release (1.1b2)", out)
        self.assertNotIn("e==1.1b2", out)
        self.assertIn("+d==1.0.1", out)
        self.assertNotIn("+D-x", out)
        self.assertIn("+a==2.0", self.run_it("--major")[1])
        self.assertIn("No version was found", self.run_it("--only", "nothing")[1])

    def test_line_ends_stay(self):
        out = pr.edit_requirements({"r.txt": "a==1.0\r\nb == 2.0 ; python_version > '3'\r\n"}.get, "r.txt", "B", "2.0", "2.1", None)
        self.assertEqual(out["r.txt"], "a==1.0\r\nb == 2.1 ; python_version > '3'\r\n")
        for line in ("ab==2.0\n", "b==2.0.1\n", "# b==2.0\n", "b==2.0,<3\n", "b>=2.0\n"):
            with self.assertRaises(pr.Refuse):
                pr.edit_requirements({"r.txt": line}.get, "r.txt", "b", "2.0", "2.1", None)

    def test_hostile_versions_and_names(self):
        plans = {os.path.join(self.app, "requirements.txt"): [
            ("PyPI", "a", "1.0", ["X"], ("1.1\nevil==1", set(), set())), ("PyPI", "a\nb", "1.0", ["X"], ("1.1", set(), set())),
            ("npm", "../x", "1.0.0", ["X"], ("1.0.1", set(), set()))]}
        self.write("requirements.txt", "a==1.0\n")
        files, done, left = pr.build(plans, self.app, pr.Folder(self.app), [], False, None)
        self.assertEqual((files, done, len(left)), ({}, [], 3))

    def test_pull_request_text_is_inert(self):
        d = {"eco": "npm", "name": "@me/x", "old": "1|<b>", "new": "1.1", "path": "a](http://evil.example)/package-lock.json", "rel": "direct",
             "ids": ["`X`"], "still": [], "major": False}
        title, body = pr.request_text([d], [], "0")
        self.assertEqual(title, "Update 1 vulnerable package")
        for bad in ("@me", "<b>", "://evil", "a](", " `X`"):
            self.assertNotIn(bad, body)


class Npm(Base):
    def setUp(self):
        super().setUp()
        self.top = {"name": "app", "dependencies": {"a": "^1.0.0"}, "devDependencies": {"tool": "1.0.0"}}
        self.pk = {"node_modules/a": entry("a", "1.0.0", dependencies={"b": "^1.0.0"}), "node_modules/b": entry("b", "1.0.0", license="MIT"),
                   "node_modules/tool": entry("tool", "1.0.0", dev=True)}
        self.vulns = {("b", "1.0.0"): {"B": "1.0.5"}}
        self.server.npm = {"b/1.0.5": about("b", "1.0.5", license="MIT")}

    def go(self, *args):
        self.write("package.json", json.dumps(self.top, indent=2) + "\n")
        self.write("package-lock.json", lock(self.top, self.pk))
        return self.run_it(*args)[1]

    def test_transitive(self):
        out = self.go()
        self.assertIn("b 1.0.0 -> 1.0.5 in package-lock.json", out)
        self.assertIn('+      "resolved": "https://registry.npmjs.org/b/-/b-1.0.5.tgz"', out)
        self.assertIn('+      "integrity": "%s"' % SUM, out)       # shown whole, and never the registry's own address
        self.assertNotIn("evil.example", out)
        self.assertNotIn("package.json\n", out.split("--- a/")[1])

    def test_direct_moves_package_json_too(self):
        self.vulns = {("a", "1.0.0"): {"A": "2.0.0"}}
        self.server.npm = {"a/2.0.0": about("a", "2.0.0", dependencies={"b": "~1.0.0"})}
        self.assertIn("may break your code", self.go())
        out = self.go("--major")
        self.assertIn('-    "a": "^1.0.0"\n+    "a": "^2.0.0"', out)
        self.assertIn("+++ b/package.json", out)
        self.publish()
        plan = re.search(r"Plan id: (\w+)", self.go("--repo", "me/app", "--major")).group(1)
        self.assertIn("Opened pull request #7", self.go("--repo", "me/app", "--major", "--open", plan))
        made = json.loads(self.git("--git-dir", self.bare, "show", "vorwatch/fix-%s:package-lock.json" % plan))
        self.assertEqual(made["packages"][""]["dependencies"]["a"], "^2.0.0")
        self.assertEqual(made["packages"]["node_modules/a"]["dependencies"], {"b": "~1.0.0"})

    def test_refused(self):
        def case(why, change):
            self.setUp()
            change()
            out = self.go()
            self.assertIn(why, out)
            self.assertIn("No version was found", out)
        reg = lambda **k: self.server.npm.update({"b/1.0.5": about("b", "1.0.5", **k)})
        case("held back by a", lambda: self.pk["node_modules/a"].update(dependencies={"b": "1.0.0"}))
        case("which the lockfile does not have", lambda: reg(dependencies={"new-one": "^1"}))
        case("development or optional package", lambda: reg(dependencies={"tool": "^1"}))
        case("install script", lambda: reg(scripts={"postinstall": "node x"}))
        case("no sha512", lambda: reg(dist={"shasum": "00"}))
        case("another package", lambda: self.server.npm.update({"b/1.0.5": about("c", "1.0.5")}))
        case("does not come from registry.npmjs.org", lambda: self.pk["node_modules/b"].update(resolved="https://npm.corp.example/b.tgz"))
        case("has an override", lambda: self.top.update(overrides={"b": "1.0.0"}))
        case("could not be asked (HTTP 404)", lambda: self.server.npm.clear())
        case("has to be asked", lambda: self.on("off"))

    def test_layout_version_2_and_nested(self):
        packages = {"": self.top, **self.pk, "node_modules/a/node_modules/b": entry("b", "1.0.0")}
        packages["node_modules/b"]["version"] = "1.4.0"
        half = {"a": {"version": "1.0.0", "dependencies": {"b": {"version": "1.0.0", "requires": {"z": "1"}}}}, "b": {"version": "1.4.0"}}
        text = json.dumps({"lockfileVersion": 2, "packages": packages, "dependencies": half}, indent="\t").replace("\n", "\r\n")
        read = {"x/package-lock.json": text, "x/package.json": json.dumps(self.top)}.get
        out = pr.edit_npm(read, "x/package-lock.json", "b", "1.0.0", "1.0.5", lambda n, v: about(n, v))["x/package-lock.json"]
        new = json.loads(out)
        self.assertEqual(new["packages"]["node_modules/b"]["version"], "1.4.0")
        self.assertEqual(new["packages"]["node_modules/a/node_modules/b"]["version"], "1.0.5")
        self.assertEqual(new["dependencies"]["a"]["dependencies"]["b"]["version"], "1.0.5")
        self.assertNotIn("requires", new["dependencies"]["a"]["dependencies"]["b"])
        self.assertIn("\r\n\t\t", out)
        with self.assertRaises(pr.Refuse):
            pr.edit_npm({"package-lock.json": json.dumps(json.loads(text)), "package.json": "{}"}.get, "package-lock.json", "b", "1.0.0", "1.0.5", None)

    def test_ranges(self):
        yes = ("^1.2.3 1.9.0", "~1.2.3 1.2.9", "1.x 1.5.0", "* 3.0.0", ">=1.0.0 <2.0.0 1.5.0", "1.0.0 - 2 2.9.9", "^0.2.1 0.2.9", "1 || 2 2.1.0",
               ">= 1.2 1.2.0", "=1.2.3 1.2.3", ">1.2 1.3.0", "<=1.2 1.2.9", "^1.0.0-rc.1 1.0.0-rc.2", " 1.0.0")
        no = ("^1.2.3 2.0.0", "~1.2.3 1.3.0", "^0.2.1 0.3.0", "^0.0.3 0.0.4", "<2 2.0.0", ">1.2 1.2.9", "^1.0.0 1.1.0-beta", "1.2.3 1.2.4", "^1.0.0 2.0.0-rc.1")
        for text in yes + no:
            wanted, version = text.rsplit(" ", 1)
            self.assertIs(pr.satisfies(version, wanted), text in yes, text)
        for odd in ("latest", "npm:x@1", "git+https://x/y", "workspace:*", None, "1.2.3.4"):
            self.assertIsNone(pr.satisfies("1.0.0", odd))


class Xml(Base):
    POM = ("<project>\n<properties><v.x>1.0</v.x></properties>\n<dependencies>\n<!-- <dependency><groupId>g</groupId><artifactId>a</artifactId>"
           "<version>1.0</version></dependency> -->\n<dependency><groupId>g</groupId><artifactId>a</artifactId><version>%s</version></dependency>\n"
           "<dependency><groupId>g</groupId><artifactId>other</artifactId><version>%s</version></dependency>\n</dependencies>\n</project>\n")

    def test_pom(self):
        for ours, other, want in (("1.0", "1.0", ("1.0.1", "1.0")), ("${v.x}", "1.0", ("${v.x}", "1.0"))):
            text = self.POM % (ours, other)
            out = pr.edit_pom({"pom.xml": text}.get, "pom.xml", "g:a", "1.0", "1.0.1", None)["pom.xml"]
            expect = self.POM % want
            self.assertEqual(out, expect.replace("<v.x>1.0<", "<v.x>1.0.1<") if "$" in ours else expect)
            self.assertTrue(pr.proven("pom.xml", text, out, "Maven", "g:a", "1.0", "1.0.1"))
        with self.assertRaises(pr.Refuse):
            pr.edit_pom({"pom.xml": self.POM % ("${v.x}", "${v.x}")}.get, "pom.xml", "g:a", "1.0", "1.0.1", None)

    def test_dotnet(self):
        text = '<Project><ItemGroup>\n<PackageReference Include="X.Y" Version="1.0.0" />\n<PackageReference Include="Z" Version="1.0.0" />\n</ItemGroup></Project>\n'
        self.write("app.csproj", text)
        self.vulns = {("x.y", "1.0.0"): {"N": "1.0.2"}}
        out = self.run_it()[1]
        self.assertIn('+<PackageReference Include="X.Y" Version="1.0.2" />', out)
        self.assertNotIn('+<PackageReference Include="Z"', out)

    def test_other_files_are_described(self):
        self.write("Cargo.lock", '[[package]]\nname = "m"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n')
        self.vulns = {("m", "1.0.0"): {"G": "1.0.1"}}
        out = self.run_it()[1]
        self.assertIn("its own package manager", out)
        self.assertIn("cargo update", out)


if __name__ == "__main__":
    unittest.main()
