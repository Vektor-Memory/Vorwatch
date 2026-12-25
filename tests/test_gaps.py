"""python test_gaps.py - fixtures are written to a temporary folder. Fake kubectl and getcap. No network."""
import base64
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "..", "bin")
PLANTED = "sk-" + "FAKEfake0123456789abcdefFAKEfake0123456789"


def write(base, rel, text, age=0):
    path = os.path.join(base, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    if age:
        os.utime(path, (time.time() - age * 86400,) * 2)
    return path


def run(tool, *args, env=None):
    return subprocess.run([sys.executable, os.path.join(BIN, tool)] + list(args), capture_output=True, text=True,
                          env=dict(os.environ, **(env or {})), timeout=150)


def fake(script):
    """a command string for the override variables (they are split on spaces)"""
    return "%s %s" % (sys.executable.replace("\\", "/"), script.replace("\\", "/"))


def rsa_line(bits):
    part = lambda b: len(b).to_bytes(4, "big") + b
    n = (1 << (bits - 1) | 1).to_bytes(bits // 8 + 1, "big")
    return "ssh-rsa " + base64.b64encode(part(b"ssh-rsa") + part(b"\x01\x00\x01") + part(n)).decode() + " someone@example"


def server(root):
    """a fake server with planted problems"""
    write(root, "etc/passwd", "root:x:0:0:r:/root:/bin/bash\ntoor:x:0:0::/home/toor:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/bash\n"
                              "bob:x:1001:1001::/home/bob:/bin/bash\nsvc:x:110:110::/var/lib/svc:/bin/bash\n")
    write(root, "etc/shadow", "root:!:1::\nalice:$6$fakehashvalue:1::\nbob::1::\nsvc:*:1::\n")
    write(root, "etc/group", "docker:x:999:alice\nbob:x:1001:\n")
    write(root, "etc/sudoers", "root ALL=(ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n")
    write(root, "etc/sudoers.d/ops", "alice ALL=(ALL) NOPASSWD: ALL\nbob ALL=(root) NOPASSWD: /usr/bin/find, /usr/bin/vim\n")
    key = rsa_line(1024)
    write(root, "home/alice/.ssh/authorized_keys", key + "\n", age=800)
    write(root, "home/bob/.ssh/authorized_keys", key + "\n")
    write(root, "home/alice/.ssh/id_rsa", "-----BEGIN OPENSSH PRIVATE KEY-----\nZmFrZQ==\n")
    write(root, "var/log/auth.log", "2025-01-01T00:00:00 h sshd[1]: started\n")
    write(root, "etc/nginx/sites-enabled/a.conf",
          "server {\n listen 80;\n server_name a.example;\n location /admin/ {\n  proxy_pass http://127.0.0.1:3000;\n }\n}\n")
    write(root, "srv/app/package.json", '{"name":"app","version":"1.0.0"}')
    write(root, "srv/app/Dockerfile", "FROM node\nRUN curl -k https://example.invalid/x | sh\nCOPY .env /app/\n")
    write(root, "srv/app/server.js", "const k = '" + PLANTED + "';\n")
    write(root, "srv/app/deploy.yaml",
          "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  namespace: default\nspec:\n  template:\n    spec:\n"
          "      containers:\n        - name: w\n          image: nginx:latest\n          command: ['a']\n          args:\n"
          "            - |\n              echo hi\n          securityContext:\n            capabilities:\n              add: [NET_ADMIN]\n"
          "---\napiVersion: v1\nkind: Service\nmetadata: {name: db}\nspec:\n  type: LoadBalancer\n  ports:\n  - port: 5432\n")
    # processes: one in /tmp as root with a public socket, one app listening publicly
    write(root, "proc/net/tcp", "sl\n 0: 00000000:1F90 0:0 0A 0 0 0 0 0 111\n 1: 00000000:0BB8 0:0 0A 0 0 0 0 0 222\n")
    for pid, inode, exe, cwd, argv in (("10", "111", "/tmp/miner (deleted)", "/tmp", "/tmp/miner"),
                                       ("11", "222", "/usr/bin/node", "/srv/app", "node\0server.js")):
        write(root, "proc/%s/cmdline" % pid, argv)
        write(root, "proc/%s/status" % pid, "Uid:\t0\t0\n")
        write(root, "proc/%s/exe" % pid, exe)
        write(root, "proc/%s/cwd" % pid, cwd)
        write(root, "proc/%s/fd/3" % pid, "socket:[%s]" % inode)


def rows(out):
    return [l.split("\t") for l in out.splitlines() if l.startswith("FIND\t")]


class Gaps(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.t = os.path.realpath(self.tmp.name)
        self.root = os.path.join(self.t, "root")
        server(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_triage_merge_ignore_expiry(self):
        a = write(self.t, "a.txt", "OK\tself-test\nFIND\tsecrets\tHIGH\tapp/a.js\tlooks like it contains a key\tw\tf\n"
                  "FIND\tnpm\tlodash\t4.17.15\tGHSA-aaaa-bbbb-cccc\tHIGH\t4.17.21\tpackage-lock.json\tCVE-2020-1111\n")
        at = lambda p, n: [{"physicalLocation": {"artifactLocation": {"uri": p}, "region": {"startLine": n}}}]
        sarif = {"runs": [{"tool": {"driver": {"name": "Trivy"}}, "results": [
            {"ruleId": "CVE-2020-1111", "level": "error", "message": {"text": "Package: lodash\nInstalled Version: 4.17.15"},
             "locations": at("package-lock.json", 9)},
            {"ruleId": "secret-x", "level": "error", "message": {"text": "secret token=" + PLANTED}, "locations": at("app/a.js", 3)}]}]}
        b = write(self.t, "b.sarif", json.dumps(sarif))
        ig = os.path.join(self.t, "ig")
        got = json.loads(run("vorwatch-triage", a, b, "--json", "--decisions", ig).stdout)["findings"]
        self.assertEqual(sorted(e["seen"] for e in got), [2, 2])
        self.assertNotIn(PLANTED, json.dumps(got))
        self.assertTrue(all(e["ranked"] and 0 < e["confidence"] <= 1 for e in got))
        ident = got[0]["id"]
        add = ("vorwatch-triage", "ignore", ident, "--days", "30", "--decisions", ig)
        self.assertEqual(run(*add).returncode, 2)  # no reason
        self.assertEqual(run(*add, "--reason", "test key").returncode, 0)
        out = run("vorwatch-triage", a, b, "--decisions", ig).stdout
        self.assertIn("1 problem(s), 1 ignored", out)
        self.assertIn("test key", out)
        write(self.t, "ig", json.dumps([{"id": ident, "state": "accepted", "detail": "old", "expires": "2000-01-01"},
                                        {"id": got[1]["id"], "state": "accepted", "detail": "forever", "expires": "2999-01-01"}]))
        out = run("vorwatch-triage", a, b, "--decisions", ig, "--fail-on", "HIGH")
        self.assertEqual(out.returncode, 1)
        self.assertIn("2 problem(s), 0 ignored", out.stdout)
        self.assertIn("has no effect", out.stdout)
        self.assertEqual(run("vorwatch-triage", write(self.t, "empty.txt", "")).returncode, 2)

    def test_iam_local(self):
        cap = write(self.t, "getcap.py", "print('/usr/bin/python3 cap_setuid=ep')\nprint('/usr/bin/ping cap_net_raw=ep')\n")
        r = run("vorwatch-iam", env={"VORWATCH_SYS_ROOT": self.root, "VORWATCH_GETCAP": fake(cap)})
        self.assertTrue(r.stdout.startswith("OK"), r.stdout + r.stderr)
        text = "\n".join(f[4] for f in rows(r.stdout))
        for want in ("toor has root rights", "bob has an empty password", "alice is in the docker group",
                     "anything as root without a password", "may run find", "may run vim", "weak key", "opens several accounts",
                     "private SSH key", "not used to log in", "not changed for", "service account svc",
                     "strong file capabilities: cap_setuid"):
            self.assertIn(want, text, r.stdout)
        self.assertNotIn("fakehash", r.stdout)
        self.assertNotIn("passphrase", r.stdout)
        self.assertNotIn("ping", text)

    def test_iam_cloud(self):
        admin = {"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}
        passrole = {"Statement": {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}}
        aws = write(self.t, "aws.json", json.dumps({
            "UserDetailList": [{"UserName": "u", "AttachedManagedPolicies": [admin],
                                "UserPolicyList": [{"PolicyName": "p", "PolicyDocument": passrole}]}],
            "RoleDetailList": [{"RoleName": "r", "AssumeRolePolicyDocument": {"Statement": [{"Effect": "Allow", "Principal": "*"}]}}]}))
        az = write(self.t, "az.json", json.dumps([{"roleDefinitionName": "Owner", "scope": "/subscriptions/1",
                                                   "principalName": "app", "principalType": "ServicePrincipal"}]))
        gcp = write(self.t, "gcp.json", json.dumps({"bindings": [{"role": "roles/owner", "members": ["serviceAccount:a@b"]},
                                                                 {"role": "roles/viewer", "members": ["allUsers"]}]}))
        r = run("vorwatch-iam", "cloud", aws, az, gcp, write(self.t, "x.json", "{}"))
        text = "\n".join(f[4] for f in rows(r.stdout))
        for want in ("full administrator", "raise its own rights", "assumed by anyone", "is Owner on", "allUsers", "has roles/owner"):
            self.assertIn(want, text)
        self.assertIn("not a recognised", r.stdout)

    def test_k8s_files_and_live(self):
        r = run("vorwatch-k8s", "files", env={"VORWATCH_PAR_ROOTS": os.path.join(self.root, "srv")})
        text = "\n".join(f[4] for f in rows(r.stdout))
        for want in ("adds risky", "no memory limit", "without a fixed version", "exposes a database", "default namespace",
                     "skips the certificate", "copied into the image"):
            self.assertIn(want, text, r.stdout)
        self.assertNotIn("ERR\t", r.stdout)
        script = write(self.t, "kubectl.py",
                       "import json,sys\nassert sys.argv[1]=='get' and 'secret' not in sys.argv[2]\nr=sys.argv[2]\nitems=[]\n"
                       "if r.startswith('pods'): items=[{'kind':'Deployment','metadata':{'name':'a','namespace':'shop'},"
                       "'spec':{'template':{'spec':{'hostNetwork':True,'containers':[{'image':'x:1'}]}}}}]\n"
                       "if r.startswith('roles'): items=[{'kind':'ClusterRoleBinding','metadata':{'name':'b'},"
                       "'roleRef':{'name':'cluster-admin'},'subjects':[{'kind':'User','name':'system:anonymous'}]}]\n"
                       "print(json.dumps({'items':items}))\n")
        live = {"VORWATCH_KUBECTL": fake(script), "VORWATCH_CLOUD_CONF": os.path.join(self.t, "cloud.conf"),
                "VORWATCH_CONFIG": os.path.join(self.t, "vorwatch.conf"), "VORWATCH_DIR": self.t, "VORWATCH_OFFLINE": ""}
        self.assertIn("k8s-live is off", run("vorwatch-k8s", "live", env=live).stdout)
        run("vorwatch-cloud", "on", "k8s-live", env=live)
        write(self.t, "vorwatch.conf", 'VORWATCH_OFFLINE="true"\n')
        self.assertIn("offline mode is on", run("vorwatch-k8s", "live", env=live).stdout)
        write(self.t, "vorwatch.conf", "")
        r = run("vorwatch-k8s", "live", env=live)
        text = "\n".join(f[4] for f in rows(r.stdout))
        for want in ("shares the host", "not logged in", "no network policy"):
            self.assertIn(want, text, r.stdout)

    def test_runtime(self):
        scan = write(self.t, "s.txt", "FIND\tcode\tHIGH\t/srv/app/server.js:1\trequest input reaches a command\tw\tf\n")
        r = run("vorwatch-runtime", scan, env={"VORWATCH_SYS_ROOT": self.root})
        text = "\n".join(f[4] for f in rows(r.stdout))
        for want in ("temporary folder", "as root on port 3000", "high finding(s)"):
            self.assertIn(want, text, r.stdout)
        self.assertIn("LIVE\t/srv/app\tpublic\troot", r.stdout)

    def test_ci(self):
        out = os.path.join(self.t, "out")
        repo = os.path.join(self.root, "srv", "app")
        r = run("vorwatch-ci", repo, "--out", out)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        data = {}
        for n in ("vorwatch.sarif", "gl-sast-report.json", "gl-secret-detection-report.json",
                  "gl-dependency-scanning-report.json", "vorwatch-triage.json"):
            with open(os.path.join(out, n), encoding="utf-8") as f:
                raw = f.read()
            self.assertNotIn(PLANTED, raw)
            data[n] = json.loads(raw)
        self.assertNotIn(PLANTED, r.stdout)
        self.assertEqual(data["vorwatch.sarif"]["version"], "2.1.0")
        self.assertTrue(data["gl-sast-report.json"]["vulnerabilities"])
        self.assertTrue(data["gl-secret-detection-report.json"]["vulnerabilities"], r.stdout)
        self.assertEqual(data["gl-sast-report.json"]["scan"]["status"], "success", r.stdout)
        ids = [e["id"] for e in data["vorwatch-triage.json"]["findings"]]
        write(repo, "vorwatch-decisions.json", json.dumps([{"id": i, "state": "accepted", "detail": "accepted for the test",
                                                          "expires": time.strftime("%Y-%m-%d")} for i in ids]))
        r = run("vorwatch-ci", repo, "--out", out)
        self.assertEqual(r.returncode, 0, r.stdout)
        with open(os.path.join(out, "vorwatch.sarif"), encoding="utf-8") as f:
            self.assertTrue(all(x.get("suppressions") for x in json.load(f)["runs"][0]["results"]))

    def test_onboard(self):
        out = os.path.join(self.t, "ob")
        start = time.monotonic()
        r = run("vorwatch-onboard", "--out", out, env={"VORWATCH_SYS_ROOT": self.root})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertLess(time.monotonic() - start, 120)
        self.assertIn("5. ", r.stdout)
        self.assertNotIn("\n6. ", r.stdout)
        with open(os.path.join(out, "vorwatch.suggested.conf"), encoding="utf-8") as f:
            conf = f.read()
        self.assertIn("/srv/app", conf)
        self.assertIn("# VORWATCH_ADMIN_URLS=", conf)
        self.assertNotIn(PLANTED, r.stdout)


if __name__ == "__main__":
    unittest.main()
