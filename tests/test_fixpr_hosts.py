#!/usr/bin/env python3
"""vorwatch-fixpr on Bitbucket Cloud and Gitea/Forgejo: stand-in APIs over a bare git repository. No outside network."""
import base64
import json
import os
import re
import unittest
import urllib.parse

import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_fixpr as base
from test_fixpr import pr, TOKEN


class Server(base.Server):
    """the calls of the official API descriptions that the tool makes, answered by git itself"""

    def answer(self):
        s, path = self.server, urllib.parse.unquote(self.path)
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        form = self.headers.get("Content-Type") == "application/x-www-form-urlencoded"
        body = urllib.parse.parse_qsl(raw.decode("ascii")) if form else json.loads(raw or b"null")
        s.seen.append((self.command, path, body))
        path, _, query = path.partition("?")
        query = dict(urllib.parse.parse_qsl(query))
        try:
            if path.startswith("/bb/repositories/me/app") and self.headers.get("Authorization") == "Bearer " + TOKEN:
                code, out = self.bitbucket(path[len("/bb/repositories/me/app"):], query, body)
            elif path.startswith("/tea/api/v1/repos/me/app") and self.headers.get("Authorization") == "token " + TOKEN:
                code, out = self.gitea(path[len("/tea/api/v1/repos/me/app"):], query, body)
            else:
                code, out = 401, {}
        except (base.subprocess.CalledProcessError, KeyError):
            code, out = 404, {}
        data = out if isinstance(out, bytes) else json.dumps(out).encode()
        self.send_response(code)
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PATCH = do_PUT = do_DELETE = answer

    def rev(self, name):
        return self.git("rev-parse", "--verify", name).decode().strip()

    def parents(self, sha):
        return self.git("rev-list", "--parents", "-1", sha).decode().split()[1:]

    def changed(self, sha):
        return self.git("diff-tree", "-r", "--name-only", "--no-commit-id", sha).decode().split()

    def rows(self, ref):
        return [re.match(r"(\d+) (\w+) (\w+)\t(.+)", l).groups() for l in self.git("ls-tree", ref).decode().splitlines()]

    def commit(self, parent, changes, branch):
        index = dict(os.environ, GIT_INDEX_FILE=self.server.bare + "/tmp-index", **base.GIT)
        run = lambda *a, data=None: base.subprocess.run(["git", "--git-dir", self.server.bare] + list(a), env=index, input=data,
                                                        capture_output=True, check=True).stdout.decode().strip()
        run("read-tree", parent)
        for path, data in changes:
            mode = run("ls-files", "-s", path).split()[0]
            run("update-index", "--cacheinfo", "%s,%s,%s" % (mode, run("hash-object", "-w", "--stdin", data=data), path))
        sha = run("commit-tree", run("write-tree"), "-p", parent, "-m", "x")
        run("update-ref", "refs/heads/" + branch, sha, "0" * 40)

    def bitbucket(self, path, query, body):
        s = self.server
        if self.command == "GET":
            if path == "":
                return 200, {"is_private": s.private, "mainbranch": {"name": "main"}}
            if path.startswith("/refs/branches/"):
                return 200, {"target": {"hash": self.rev("refs/heads/" + path[15:])}}
            if path.startswith("/src/"):
                sha, _, at = path[5:].partition("/")
                if at and not at.endswith("/"):
                    return 200, self.git("cat-file", "blob", "%s:%s" % (sha, at))
                page = int(query.get("page", 1))       # one entry a page, so that "next" is followed
                rows = self.rows("%s:%s" % (sha, at.rstrip("/")))
                mode, kind, _, name = rows[page - 1]
                got = {"values": [{"path": at + name, "type": "commit_directory" if kind == "tree" else "commit_file",
                                   "attributes": {"100755": ["executable"], "120000": ["link"]}.get(mode, [])}]}
                if page < len(rows):
                    got["next"] = "http://127.0.0.1:%d/bb/repositories/me/app%s?pagelen=100&page=%d" % (s.server_port, path, page + 1)
                return 200, got
            if path.startswith("/commit/"):
                return 200, {"parents": [{"hash": p} for p in self.parents(path[8:])]}
            if path.startswith("/diffstat/"):
                return 200, {"values": [{"status": "modified", "new": {"path": p}} for p in self.changed(path[10:])]}
            if path == "/pullrequests":
                return 200, {"values": s.pulls}
        if self.command == "POST" and path == "/src":
            fields = dict(body)
            self.commit(fields["parents"], [(k[1:], v.encode()) for k, v in body if k.startswith("/")], fields["branch"])
            return 201, b""
        if self.command == "POST" and path == "/pullrequests":
            if s.pull_fails:
                return 500, {}
            s.pulls.append(dict(body, id=7, source={"branch": body["source"]["branch"], "repository": {"full_name": "me/app"}}))
            return 201, {"id": 7}
        return 405, {}

    def gitea(self, path, query, body):
        s = self.server
        if self.command == "GET":
            if path == "":
                return 200, {"default_branch": "main", "private": s.private, "archived": False}
            if path.startswith("/branches/"):
                return 200, {"commit": {"id": self.rev("refs/heads/" + path[10:])}}
            what, _, ref = path.rpartition("/")
            if what == "/git/commits":
                return 200, {"commit": {"tree": {"sha": self.rev(ref + "^{tree}")}}, "parents": [{"sha": p} for p in self.parents(ref)],
                             "files": [{"filename": p} for p in self.changed(ref)]}
            if what == "/git/trees":
                rows, page = self.rows(ref), int(query["page"])      # one entry a page
                return 200, {"truncated": page < len(rows), "tree": [dict(zip(("mode", "type", "sha", "path"), rows[page - 1]))]}
            if what == "/git/blobs":
                return 200, {"encoding": "base64", "content": base64.b64encode(self.git("cat-file", "blob", ref)).decode()}
            if path == "/pulls":
                return 200, s.pulls if query["page"] == "1" else []
        if self.command == "POST" and path == "/contents":
            parent = self.rev("refs/heads/" + body["branch"])
            if s.moves:            # somebody pushes just before the commit is made
                self.commit(parent, [], "moved")
                parent = self.rev("moved")
            for f in body["files"]:
                if self.rev("%s:%s" % (parent, f["path"])) != f["sha"]:
                    return 422, {}
            self.commit(parent, [(f["path"], base64.b64decode(f["content"])) for f in body["files"]], body["new_branch"])
            return 201, {}
        if self.command == "POST" and path == "/pulls":
            if s.pull_fails:
                return 500, {}
            s.pulls.append({"number": 7, "base": body["base"], "head": {"ref": body["head"], "repo": {"full_name": "me/app"}}})
            return 201, {"number": 7}
        return 405, {}


class Both:
    host = ""

    def setUp(self):
        real, base.Server = base.Server, Server
        try:
            super().setUp()
        finally:
            base.Server = real
        self.server.moves = False
        url = "http://127.0.0.1:%d" % self.server.server_port
        os.environ.update(VORWATCH_BITBUCKET_API_BASE=url + "/bb", VORWATCH_GITEA_URL=url + "/tea")
        self.write("sub/requirements.txt", "Django==3.0.1  # web & co\r\nflask==2.0.0\r\n")
        self.write("other.txt", "x\n")
        self.vulns = {("django", "3.0.1"): {"GHSA-aaaa-bbbb-cccc": "3.0.9"}}
        self.publish()

    def go(self, *args):
        return self.run_it("--host", self.host, "--repo", "me/app", *args)

    def plan(self, *args):
        code, out = self.go(*args)
        self.assertEqual(code, 0, out)
        return re.search(r"Plan id: (\w+)", out).group(1), out

    def test_off_by_default(self):
        os.remove(self.conf)
        code, out = self.go("--open", "0" * 16)
        self.assertEqual((code, self.server.seen), ("stop", []), out)

    def test_diff_first_then_one_branch_and_one_pull_request(self):
        plan, out = self.plan()
        self.assertIn("+Django==3.0.9  # web & co", out)
        self.assertEqual((self.writes(), self.branches()), ([], ["main"]))
        code, out = self.go("--open", plan)
        self.assertEqual(code, 0, out)
        self.assertIn("Opened pull request #7", out)
        branch = "vorwatch/fix-" + plan
        self.assertEqual(self.git("--git-dir", self.bare, "rev-parse", "main", branch + "^").split(), [self.main] * 2)
        self.assertEqual(self.git("--git-dir", self.bare, "diff", "--numstat", "main", branch).split(),
                         ["1", "1", "sub/requirements.txt"])
        self.assertEqual(len(self.writes()), 2)
        self.assertNotIn("force", json.dumps(self.server.seen))
        code, out = self.go("--open", plan)
        self.assertEqual(code, "stop")
        self.assertIn("#7", out)

    def test_wrong_id_or_moved_branch_sends_nothing(self):
        plan, _ = self.plan()
        self.assertEqual(self.go("--open", "0" * 16)[0], "stop")
        self.git("--git-dir", self.bare, "update-ref", "refs/heads/main",
                 self.git("--git-dir", self.bare, "commit-tree", "main^{tree}", "-p", "main", "-m", "later").strip())
        self.assertEqual(self.go("--open", plan)[0], "stop")
        self.assertEqual(self.writes(), [])

    def test_a_failed_pull_request_can_be_repeated(self):
        plan, _ = self.plan()
        self.server.pull_fails = True
        self.assertIn("was not opened (HTTP 500)", self.go("--open", plan)[1])
        self.server.pull_fails = False
        code, out = self.go("--open", plan)
        self.assertEqual(code, 0, out)

    def test_a_taken_branch_is_left_alone(self):
        plan, _ = self.plan()
        self.git("--git-dir", self.bare, "update-ref", "refs/heads/vorwatch/fix-" + plan, self.main)
        self.assertIn("left alone", self.go("--open", plan)[1])
        self.assertEqual(self.writes(), [])

    def test_public_repository(self):
        self.server.private = False
        self.assertEqual(self.go()[0], "stop")
        self.plan("--allow-public", "me/app")

    def test_only_these_writes_are_possible(self):
        g = pr.HOSTS[self.host][0]("me/app", "")
        for path, body in self.forbidden:
            with self.assertRaises(pr.Stop):
                g.post(path, "x", body)
        self.assertEqual(self.writes(), [])


class Bitbucket(Both, base.Base):
    host = "bitbucket"
    forbidden = (("/pullrequests/7/merge", {}), ("/src", [("branch", "main"), ("/a", "x")]), ("/src", [("/a", "x")]),
                 ("/src", [("branch", "vorwatch/fix-1"), ("files", "a")]),
                 ("/src", [("branch", "vorwatch/fix-1"), ("branch", "main")]), ("/pullrequests", {"source": {"branch": {"name": "main"}}}))

    def test_the_token_goes_to_bitbucket_only(self):
        os.environ["VORWATCH_BITBUCKET_API_BASE"] = "https://evil.example"
        self.assertIn("not sent", self.go()[1])


class Gitea(Both, base.Base):
    host = "gitea"
    forbidden = (("/pulls/7/merge", {}), ("/contents", {"new_branch": "main"}), ("/contents", {"branch": "main"}),
                 ("/contents", {"new_branch": "vorwatch/fix-1", "force_push": True}), ("/pulls", {"head": "main"}))

    def test_forgejo_is_the_same(self):
        plan, _ = self.plan()
        self.host = "forgejo"
        self.assertEqual(self.plan()[0], plan)

    def test_a_branch_that_moved_during_the_commit_gets_no_pull_request(self):
        plan, _ = self.plan()
        self.server.moves = True
        self.assertIn("no pull request was opened", self.go("--open", plan)[1])
        self.assertEqual(self.server.pulls, [])

    def test_the_server_has_to_be_named_and_https(self):
        for url in ("", "http://git.example.org", "https://u:p@git.example.org"):
            os.environ["VORWATCH_GITEA_URL"] = url
            self.assertEqual(self.go()[0], "stop", url)
        self.assertEqual(self.server.seen, [])


if __name__ == "__main__":
    unittest.main()
