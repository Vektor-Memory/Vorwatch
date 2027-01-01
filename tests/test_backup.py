#!/usr/bin/env python3
"""vorwatch-backup with stand-in programs and made-up folders: no backup tool, no network, no real backup."""
import importlib.machinery
import importlib.util
import io
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.dont_write_bytecode = True
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
TOOL = os.path.join(ROOT, "bin", "vorwatch-backup")
_l = importlib.machinery.SourceFileLoader("vwbackup", TOOL)
b = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwbackup", _l))
_l.exec_module(b)
CANARY = "made-up-" + "Zq7" * 5
# every stand-in writes down how it was called
LOG = "import sys,os,json\nopen(%r,'a').write(json.dumps([os.path.basename(sys.argv[0])]+sys.argv[1:])+'\\n')\na=sys.argv[1:]\n"


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def iso(hours):
    return time.strftime("%Y-%m-%dT%H:%M:%S.123456789Z", time.gmtime(time.time() - hours * 3600))


@unittest.skipIf(os.name != "posix", "Linux only")
class Box(unittest.TestCase):
    conf_mode = 0o600

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = os.path.realpath(t.name)
        os.chmod(self.t, 0o755)
        self.calls = self.at("calls")
        for d in ("bin", "data", "live/etc", "live/app", "restore"):
            os.makedirs(self.at(d))
        self.put("live/etc/a.conf", "hello")
        self.put("live/app/x.js", "x")
        self.put("pw", CANARY, 0o600)
        old = dict(os.environ)
        self.addCleanup(lambda: (os.environ.clear(), os.environ.update(old)))
        os.environ.update(PATH=self.at("bin") + ":" + old.get("PATH", ""), VORWATCH_DIR=self.at("data"), VORWATCH_BACKUP_CONFIG=self.at("backups.json"),
                          VORWATCH_CLOUD_CONF=self.at("cloud.conf"), VORWATCH_CONFIG=self.at("none"), VORWATCH_OFFLINE="")
        # the test folder may itself be under /tmp; that rule has its own test
        temp, b.TEMP = b.TEMP, ("/nowhere",)
        self.addCleanup(setattr, b, "TEMP", temp)

    def at(self, *names):
        return os.path.join(self.t, *names)

    def put(self, name, text, mode=0o644):
        os.makedirs(os.path.dirname(self.at(name)), exist_ok=True)
        with open(self.at(name), "w") as f:
            f.write(text)
        os.chmod(self.at(name), mode)
        return self.at(name)

    def program(self, name, body):
        self.put("bin/" + name, "#!%s -I\n" % sys.executable + LOG % self.calls + body, 0o755)

    def called(self):
        try:
            with open(self.calls) as f:
                return [json.loads(l) for l in f]
        except FileNotFoundError:
            return []

    def check(self, *entries, alerts=False, **more):
        self.put("backups.json", json.dumps(dict({"backups": list(entries)}, **more)), self.conf_mode)
        run, out = b.vwp.Run(), io.StringIO()
        with redirect_stdout(out):
            b.scan(run, alerts)
        self.alerts = [l.split("\t", 1)[1] for l in out.getvalue().splitlines()]
        everything = repr((run.finds, run.stats, run.errors, out.getvalue())) + read(self.at("data", b.STATUS))
        self.assertNotIn(CANARY, everything)
        self.doc = json.loads(read(self.at("data", b.STATUS)))
        self.finds = [(f[1], f[3]) for f in run.finds]
        self.errors = [e[1] for e in run.errors]
        self.text = "\n".join(f[3] for f in run.finds)
        return self.doc["backups"][0]["state"]

    # ---- restic stand-in: answers from a list of snapshots; the real program is used by parity/scoreboard.py
    def restic(self, *snaps, rc=0, nodes=None):
        rows = []
        for i, s in enumerate(snaps):
            rows.append(dict({"id": "%064x" % (i + 1), "time": iso(1), "hostname": socket.gethostname(), "paths": [self.at("live")],
                              "summary": {"total_bytes_processed": 100, "total_files_processed": 2}}, **s))
        nodes = nodes if nodes is not None else [
            (self.at("live"), "dir"), (self.at("live/etc"), "dir"), (self.at("live/etc/a.conf"), "file"), (self.at("live/app"), "dir"), (self.at("live/app/x.js"), "file")]
        self.program("restic", """
if %d: sys.exit(%d)
if a[0]=='snapshots': print(%r)
if a[0]=='ls':
    for p,k in %r:
        if len(a)<6 or p==a[5] or os.path.dirname(p)==a[5]: print(json.dumps({'path':p,'type':k,'size':5,'struct_type':'node'}))
if a[0]=='restore':
    into=a[a.index('--target')+1]
    for i,x in enumerate(a):
        if x=='--include':
            p=into+a[i+1]; os.makedirs(os.path.dirname(p),exist_ok=True); open(p,'w').write(open(%r).read() if os.path.exists(%r) else open(a[i+1]).read())
""" % (rc, rc, json.dumps(rows), nodes, self.at("bad"), self.at("bad")))

    def entry(self, **more):
        os.makedirs(self.at("repo/data"), exist_ok=True)
        return dict({"name": "nightly", "tool": "restic", "repository": self.at("repo"), "password_file": self.at("pw"),
                     "paths": [self.at("live/etc")], "key_copy_elsewhere": True}, **more)


class Restic(Box):
    def test_good_backup_and_read_only_calls(self):
        self.restic({})
        self.assertEqual(self.check(self.entry()), "warning")       # a folder this account can write
        self.assertFalse([f for f in self.finds if f[0] == "HIGH"], self.finds)
        self.assertFalse(self.errors)
        self.assertIn("can delete its own backups", self.text)
        for c in self.called():
            self.assertIn(c[1], ("snapshots", "ls"))
            self.assertIn("--no-lock", c)
            self.assertIn("--no-cache", c)
        self.assertEqual(stat.S_IMODE(os.stat(self.at("data", b.STATUS)).st_mode), 0o600)
        first = self.doc["backups"][0]
        self.assertEqual((first["copies"], first["size_bytes"], first["last_source"]), (1, 100, "restic snapshot"))

    def test_old_none_future_and_other_host(self):
        self.restic({"time": iso(30)})
        self.assertEqual(self.check(self.entry()), "problem")
        self.assertIn("over the 26 hour limit", self.text)
        self.check(self.entry(max_age_hours=48))
        self.assertNotIn("hour limit", self.text)
        self.restic()
        self.check(self.entry())
        self.assertIn("no backup was found", self.text)
        self.restic({"time": iso(-5)})
        self.assertEqual(self.check(self.entry()), "unknown")
        self.restic({"hostname": "another-box"})
        self.assertEqual(self.check(self.entry()), "problem")
        self.assertIn("no backup of this server", self.text)
        self.assertNotEqual(self.check(self.entry(host="another-box")), "problem")

    def test_paths(self):
        self.put("other/x", "x")
        self.restic({})
        self.check(self.entry(paths=[self.at("live/etc"), self.at("other"), self.at("gone")]))
        self.assertIn(("HIGH", self.at("other") + " is not in any backup"), self.finds)
        self.assertIn(("LOW", self.at("gone") + " is named as important but is not on this server"), self.finds)
        self.assertNotIn("live/etc is", self.text)
        # an excluded folder, and one saved empty (one file system only)
        self.restic({}, nodes=[(self.at("live"), "dir"), (self.at("live/app"), "dir")])
        self.check(self.entry(paths=[self.at("live/etc"), self.at("live/app")]))
        self.assertIn("live/etc is left out", self.text)
        self.assertIn("live/app is in the backup as an empty folder", self.text)
        # one job runs, the other stopped: the fresh one must not hide it
        self.restic({"paths": [self.at("other")]}, {"time": iso(90)})
        self.check(self.entry())
        self.assertIn("live/etc was last in a backup on", self.text)

    def test_a_path_through_a_link(self):
        os.symlink(self.at("live"), self.at("link"))
        self.restic({})
        self.check(self.entry(paths=[self.at("link/etc")]))
        self.assertNotIn("link/etc is", self.text)
        self.restic({"paths": [self.at("link")]}, nodes=[(self.at("link"), "symlink")])     # only the link itself was saved
        self.check(self.entry(paths=[self.at("link")]))
        self.assertIn("left out of the backup", self.text)

    def test_size_and_secret_names(self):
        half = {"summary": {"total_bytes_processed": 100, "total_files_processed": 2}}
        full = {"time": iso(9), "summary": {"total_bytes_processed": 900, "total_files_processed": 9}}
        self.restic(half, full, nodes=[(self.at("live/etc"), "dir"), (self.at("live/etc/.env"), "file"), (self.at("live/etc/.env.example"), "file")])
        self.check(self.entry())
        self.assertIn("less than half the size", self.text)
        note = [c for c in self.doc["backups"][0]["checks"] if c["id"] == "secrets"][0]
        self.assertEqual(note["state"], "note")
        self.assertIn("1 file(s) with secret names", note["text"])
        self.restic({"summary": {"total_bytes_processed": 0, "total_files_processed": 0}})
        self.check(self.entry())
        self.assertIn("holds no files", self.text)

    def test_failures_are_not_good(self):
        for rc, words in ((12, "does not open the repository"), (10, "was not found"), (1, "exit code 1")):
            self.restic(rc=rc)
            self.assertEqual(self.check(self.entry()), "unknown")
            self.assertIn(words, self.errors[0])
        self.program("restic", "print('{not json')")
        self.assertEqual(self.check(self.entry()), "unknown")
        self.program("restic", "import time; time.sleep(60)")
        keep, b.seconds = b.seconds, lambda: 1
        self.addCleanup(setattr, b, "seconds", keep)
        self.check(self.entry())
        self.assertIn("did not finish", self.errors[0])
        os.chmod(self.at("bin/restic"), 0o757)
        self.check(self.entry())
        self.assertIn("another account could have changed it", self.errors[0])

    def test_marker_when_the_tool_cannot_answer(self):
        self.restic(rc=1)
        self.put("ok", "")
        self.assertEqual(self.check(self.entry(marker=self.at("ok"))), "unknown")    # an age, but the failure still shows
        self.assertEqual(self.doc["backups"][0]["last_source"], "marker file")

    def test_password_file(self):
        self.restic({})
        os.chmod(self.at("pw"), 0o644)
        self.check(self.entry())
        self.assertIn("open to other accounts (mode 644)", self.text)
        for place, words in (("repo/pw", "inside the repository"), ("www/pw", "inside a web folder")):
            os.environ["VORWATCH_WEB_ROOTS"] = self.at("www")
            self.check(self.entry(password_file=self.put(place, CANARY, 0o600)))
            self.assertIn(words, self.text)
        b.TEMP = (self.t,)
        self.check(self.entry())
        self.assertIn("in a temporary folder", self.text)
        self.assertEqual(self.check(self.entry(password_file=self.at("nope"))), "unknown")

    def test_remote_needs_the_switch(self):
        self.restic({})
        repo = "rest:https://bob:%s@backup.example/r" % CANARY
        self.assertEqual(self.check(self.entry(repository=repo)), "unknown")
        self.assertIn("backup-read is off", self.errors[0])
        self.assertFalse(self.called())
        self.put("cloud.conf", "VORWATCH_CLOUD_BACKUP_READ=on\n")
        self.assertEqual(self.check(self.entry(repository=repo)), "ok")
        self.assertIn("not confirmed as append only", self.text)
        ledger = read(self.at("data/outbound.jsonl"))
        self.assertIn("backup.example", ledger)
        self.assertNotIn(CANARY, ledger + repr(self.called()))      # not in the program's arguments either
        self.check(self.entry(repository=repo, append_only=True))
        self.assertNotIn("append only", self.text)
        self.assertNotIn("holds a password", self.text)
        self.conf_mode = 0o644
        self.check(self.entry(repository=repo))
        self.assertIn("settings file, which holds a password,", self.text)

    def test_env_file_takes_no_command(self):
        env = self.put("env", "export AWS_ACCESS_KEY_ID='abc'\nRESTIC_PASSWORD_COMMAND=touch /tmp/x\nLD_PRELOAD=/x\nPATH=/x\n", 0o600)
        self.restic({})
        self.assertEqual(b.Restic({"repository": "s3:x", "password_file": "/p", "env_file": env}).extra(), {"AWS_ACCESS_KEY_ID": "abc"})

    def test_test_restore(self):
        self.restic({})
        self.check(self.entry())
        keep = tempfile.tempdir
        tempfile.tempdir = self.at("restore")
        self.addCleanup(setattr, tempfile, "tempdir", keep)

        def go(*args):
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(out):
                rc = b.test_restore(list(args))
            self.assertEqual(os.listdir(self.at("restore")), [])        # always cleaned up
            return rc, out.getvalue()
        handlers = {s: b.signal.getsignal(s) for s in (b.signal.SIGTERM, b.signal.SIGHUP, b.signal.SIGINT)}
        self.addCleanup(lambda: [b.signal.signal(s, h) for s, h in handlers.items()])
        self.put("live/app/x.js", "12345")
        rc, out = go("nightly", "--files", "5")
        self.assertEqual((rc, out.count("matches the live file")), (0, 2), out)
        self.assertIn("a test restore of 2 file(s) passed", read(self.at("data", b.STATUS)))     # shown before the next check too
        self.check(self.entry())
        self.assertNotIn("never tested", self.text)
        self.assertEqual(self.doc["backups"][0]["restore_test"]["result"], "ok")
        self.put("bad", "wrong")
        rc, out = go("nightly", "--file", self.at("live/etc/a.conf"))
        self.assertEqual(rc, 0, out)       # the live file has another date than the made-up snapshot: changed, not broken
        self.assertIn("only the size was compared", out)
        self.put("bad", "wrong size")
        self.assertEqual(go("nightly")[0], 1)
        self.check(self.entry())
        self.assertIn("did not pass", self.text)
        for bad in ((), ("nightly", "--files", "0"), ("nightly", "--file", "/etc/*"), ("nightly", "--file", "../x"), ("nightly", "more")):
            self.assertEqual(go(*bad)[0], 2)
        self.assertEqual(go("other")[0], 2)
        self.assertEqual(read(self.at("live/etc/a.conf")), "hello")

    def test_a_changed_copy_of_an_unchanged_file_fails(self):
        self.put("restore/x/live", "wrong")
        live = self.put("live2", "right")
        os.makedirs(self.at("restore") + os.path.dirname(live), exist_ok=True)
        with open(self.at("restore") + live, "w") as f:
            f.write("wrong")
        self.assertFalse(b.compare(live, 5, int(os.stat(live).st_mtime), self.at("restore"))[0])


class Tarsnap(Box):
    def tarsnap(self, rights, archives=()):
        self.program("tarsnap-keymgmt", "print('This key has permissions for: %s.')" % rights)
        self.program("tarsnap", "assert a[0]=='--list-archives'\nfor l in %r: print(l)" % [
            "%s\t%s\ttarsnap -c -f x -C /srv app /etc" % (n, time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(time.time() - h * 3600))) for n, h in archives])
        return {"name": "offsite", "tool": "tarsnap", "key_file": self.at("pw"), "key_copy_elsewhere": True}

    def test_full_key(self):
        self.put("cloud.conf", "VORWATCH_CLOUD_BACKUP_READ=on\n")
        e = self.tarsnap("reading, writing, and deleting", [("a-1", 40), ("a-2", 3), ("a-3.part", 0)])
        self.assertEqual(self.check(dict(e, paths=["/etc", "/srv/app", "/home"])), "problem")
        self.assertIn("can delete the backups", self.text)
        self.assertIn(("HIGH", "/home is not named in the newest backup"), self.finds)
        self.assertNotIn("/srv/app is", self.text)
        self.assertEqual(self.doc["backups"][0]["copies"], 2)
        self.assertNotIn("hour limit", self.text)
        for c in self.called():
            self.assertFalse({"-d", "--delete", "--nuke", "--fsck", "--fsck-prune", "--recover", "-c", "--outkeyfile"} & set(c), c)

    def test_write_only_key(self):
        e = self.tarsnap("writing")
        self.assertEqual(self.check(e), "unknown")
        self.assertIn("marker", self.errors[0])
        self.assertEqual(self.check(dict(e, marker=self.put("ok", ""))), "ok")
        self.assertFalse([c for c in self.called() if c[0] == "tarsnap"])
        self.tarsnap("writing and nuking")
        self.check(e)
        self.assertIn("can delete the backups", self.text)

    def test_off_and_unknown_rights(self):
        e = self.tarsnap("reading and writing", [("a", 1)])
        self.check(e)
        self.assertIn("backup-read is off", self.errors[0])
        self.program("tarsnap-keymgmt", "sys.exit(1)")
        self.check(e)
        self.assertIn("what the key may do is not known", self.errors[0])


class Others(Box):
    def test_borg(self):
        self.program("borg", "print(json.dumps({'archives':[{'name':'a','start':%r},{'name':'b.checkpoint','start':%r}],'encryption':{'mode':'none'}}))" % (
            iso(2)[:19] + ".000000", iso(0)[:19]))
        os.makedirs(self.at("repo/data"))
        self.assertEqual(self.check({"name": "b", "tool": "borg", "repository": self.at("repo"), "password_file": self.at("pw")}), "warning")
        self.assertIn("not encrypted", self.text)
        self.assertEqual(self.doc["backups"][0]["copies"], 1)
        self.assertIn("--bypass-lock", self.called()[0])

    def test_borg_over_ssh_with_its_own_key(self):
        self.program("borg", "open(%r,'w').write(os.environ.get('BORG_RSH','none'))\nprint(json.dumps({'archives':[{'name':'a','start':%r}]}))" % (
            self.at("rsh"), iso(1)[:19]))
        e = {"name": "b", "tool": "borg", "repository": "ssh://u@h.example:2222/r", "ssh_key_file": self.at("pw"), "known_hosts_file": self.at("kh")}
        self.check(e)
        self.assertIn("backup-read is off", self.errors[0])
        self.put("cloud.conf", "VORWATCH_CLOUD_BACKUP_READ=on\n")
        self.check(e)
        self.assertEqual(read(self.at("rsh")), "ssh -oBatchMode=yes -oIdentitiesOnly=yes -i %s -oStrictHostKeyChecking=yes -oUserKnownHostsFile=%s" % (
            self.at("pw"), self.at("kh")))
        self.check({"name": "b", "tool": "borg", "repository": "ssh://u@h.example/r"})
        self.assertEqual(read(self.at("rsh")), "none")
        for bad in ("/k -oProxyCommand=id", "/k'x", "/k;id", "/k%h"):
            os.unlink(self.calls)  if os.path.exists(self.calls) else None
            self.assertEqual(self.check(dict(e, ssh_key_file=bad)), "unknown")
            self.assertEqual(self.called(), [])

    # ---- kopia stand-in (the real program was run by hand, see parity/records)
    def kopia(self, *snaps, storage=None, rc=0):
        rows = [{"id": "x", "source": {"host": socket.gethostname().upper(), "userName": "root", "path": s.get("path", self.at("live"))},
                 "startTime": iso(s.get("hours", 1)), "rootEntry": {"summ": {"size": s.get("size", 100), "files": s.get("files", 2),
                 "numFailed": s.get("failed", 0)}}, **s.get("more", {})} for s in snaps]
        self.program("kopia", "assert os.environ['KOPIA_PASSWORD']==%r\nif %d: sys.exit(%d)\nprint(%r)" % (CANARY, rc, rc, json.dumps(rows)))
        os.makedirs(self.at("repo"), exist_ok=True)
        self.put("kopia.config", json.dumps({"storage": storage or {"type": "filesystem", "config": {"path": self.at("repo")}}}), 0o600)
        return {"name": "k", "tool": "kopia", "config_file": self.at("kopia.config"), "password_file": self.at("pw"),
                "paths": [self.at("live/etc")], "key_copy_elsewhere": True}

    def test_kopia(self):
        e = self.kopia({}, {"hours": 9, "size": 900}, {"hours": 0, "more": {"incomplete": "canceled"}})
        self.assertEqual(self.check(e), "warning")
        self.assertIn("less than half the size", self.text)
        self.assertEqual((self.doc["backups"][0]["copies"], self.doc["backups"][0]["last_source"]), (2, "kopia snapshot"))
        call = self.called()[0]
        self.assertEqual(call[1:4], ["snapshot", "list", "--all"])
        self.assertNotIn(CANARY, repr(call))
        self.put("other/x", "x")
        self.check(dict(self.kopia({"failed": 3}), paths=[self.at("live/etc"), self.at("other")]))
        self.assertIn("could not read 3 item(s)", self.text)
        self.assertIn(("HIGH", self.at("other") + " is not in any backup"), self.finds)
        self.assertEqual(self.check(self.kopia({"hours": 40})), "problem")
        self.assertEqual(self.check(self.kopia({}, rc=1)), "unknown")
        self.assertIn("exit code 1", self.errors[0])
        self.assertEqual(self.check(dict(self.kopia({}), host="elsewhere")), "problem")

    def test_kopia_stale_source_is_not_hidden(self):
        e = self.kopia({}, {"hours": 90 * 24, "failed": 3, "path": self.at("live/app")})
        self.assertEqual(self.check(e), "problem")
        self.assertIn(self.at("live/app") + " was last backed up on", self.text)
        self.assertIn("could not read 3 item(s)", self.text)

    def test_kopia_storage_that_starts_programs_or_is_remote(self):
        for storage in ({"type": "rclone", "config": {"rcloneExePath": "/tmp/x"}},
                        {"type": "sftp", "config": {"host": "h", "externalSSH": True, "sshCommand": "/tmp/x"}}):
            self.assertEqual(self.check(self.kopia({}, storage=storage)), "unknown")
            self.assertEqual(self.called(), [])
        # what kopia itself writes for sftp: sshCommand is there but not used
        self.check(self.kopia({}, storage={"type": "sftp", "config": {"host": "h", "externalSSH": False, "sshCommand": "ssh"}}))
        self.assertIn("backup-read is off", self.errors[0])
        self.assertEqual(self.called(), [])
        e = self.kopia({}, storage={"type": "s3", "config": {"endpoint": "s3.example", "bucket": "b"}})
        self.check(e)
        self.assertIn("backup-read is off", self.errors[0])
        self.assertEqual(self.called(), [])
        self.put("cloud.conf", "VORWATCH_CLOUD_BACKUP_READ=on\n")
        self.assertEqual(self.check(e), "ok")
        self.assertIn("s3.example", read(self.at("data/outbound.jsonl")))
        os.chmod(self.at("kopia.config"), 0o666)
        os.unlink(self.calls)
        self.assertEqual(self.check(e), "unknown")
        self.assertEqual(self.called(), [])

    def folder(self, *files):
        for name, size, hours in files:
            p = self.put("dumps/" + name, "x" * size, 0o600)
            os.utime(p, (time.time() - hours * 3600,) * 2)
        return {"name": "db", "tool": "folder", "path": self.at("dumps")}

    def test_folder(self):
        e = self.folder(("db-1.sql", 100, 25), ("db-2.sql", 90, 1), ("db-3.sql.part", 1, 0))
        self.check(e)
        self.assertFalse([f for f in self.finds if "disk" not in f[1]], self.finds)
        limits = [c for c in self.doc["backups"][0]["checks"] if c["id"] == "limits"]
        self.assertIn("not known", limits[0]["text"])
        self.folder(("db-4.sql", 10, 0.5))
        self.check(e)
        self.assertIn("less than half", self.text)
        self.check(dict(e, min_size_bytes=50))
        self.assertIn("under the least you expect", self.text)
        os.chmod(self.at("dumps/db-4.sql"), 0o644)
        self.check(e)
        self.assertIn("every account can read 1 backup file", self.text)
        os.chmod(self.at("dumps"), 0o700)
        self.check(e)
        self.assertNotIn("every account", self.text)
        self.check(dict(e, path=self.at("not-there")))
        self.assertEqual(self.doc["backups"][0]["state"], "unknown")

    def test_marker(self):
        e = {"name": "any", "tool": "marker", "path": self.put("ok", "")}
        self.assertEqual(self.check(e), "ok")
        os.utime(self.at("ok"), (1, 1))
        self.assertEqual(self.check(e), "problem")
        os.unlink(self.at("ok"))
        self.assertEqual(self.check(e), "problem")
        self.assertIn("no backup was recorded", self.text)

    def test_settings_are_data_only(self):
        good = {"name": "any", "tool": "marker", "path": self.put("ok", "")}
        bad = [dict(good, name="c", command="touch /tmp/x"), dict(good, name="d", tool="sh"), dict(good, name="e", path="rel"),
               dict(good, name="f", max_age_hours=0), dict(good, name="g", max_age_hours=True), "text", dict(good),
               {"name": "h", "tool": "restic", "repository": "sftp:-oProxyCommand=id:/x", "password_file": "/p"},
               {"name": "i", "tool": "restic", "repository": "rclone:x:y", "password_file": "/p"},
               {"name": "j", "tool": "borg", "repository": "ssh://-oProxyCommand=id/x"}]
        self.check(good, *bad)
        self.assertEqual([x["state"] for x in self.doc["backups"]], ["ok"] + ["unknown"] * len(bad))
        self.assertEqual(self.called(), [])
        for text in ("{", "[]", '{"backups": []}', '{"backups": [{}], "run": "x"}'):
            self.put("backups.json", text, 0o600)
            self.assertRaises(b.Problem, b.settings)
        self.put("backups.json", json.dumps({"backups": [good]}), 0o666)
        self.assertRaises(b.Problem, b.settings)

    def test_repository_place_hides_the_sign_in(self):
        for repo, want in (("rest:https://u:p@h.example:8000/x", "rest h.example:8000"), ("sftp:u@h.example:/x", "sftp h.example"),
                           ("ssh://u@h.example:22/x", "ssh h.example:22"), ("b2:bucket:x", "b2")):
            self.assertEqual(b.place(repo), want)

    def test_alerts_once(self):
        e = {"name": "any", "tool": "marker", "path": self.put("ok", "")}
        self.check(e, alerts=True)
        self.assertEqual(self.alerts, [])
        os.utime(self.at("ok"), (1, 1))
        self.check(e)                       # run by hand: does not use up the alert
        self.check(e, alerts=True)
        self.assertEqual(len(self.alerts), 1)
        os.utime(self.at("ok"), (99999, 99999))
        self.check(e, alerts=True)
        self.assertEqual(self.alerts, [])   # still old, another date
        os.utime(self.at("ok"))
        self.check(e, alerts=True)
        os.utime(self.at("ok"), (1, 1))
        self.check(e, alerts=True)
        self.assertEqual(len(self.alerts), 1)
        # settings that go away are said once, and the old result is not shown as current
        os.unlink(self.at("backups.json"))
        for want in (1, 0):
            out = io.StringIO()
            with redirect_stdout(out):
                b.scan(b.vwp.Run(), True)
            self.assertEqual(out.getvalue().count("ALERT"), want)
        self.assertIn("error", json.loads(read(self.at("data", b.STATUS))))

    def test_command(self):
        """through bin/vorwatch: off by default, on with the setting"""
        self.put("ok", "")
        os.utime(self.at("ok"), (1, 1))
        self.put("backups.json", json.dumps({"backups": [{"name": "any", "tool": "marker", "path": self.at("ok")}]}), 0o600)
        cli = ["bash", os.path.join(ROOT, "bin", "vorwatch"), "backup"]
        r = subprocess.run(cli, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("FIND\tbackup\tHIGH\tany (marker)", r.stdout)
        r = subprocess.run(cli + ["show"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertIn("PROBLEM  any (marker)", r.stdout)
        self.assertEqual(subprocess.run(cli + ["delete"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT).returncode, 2)
        # the scheduled part alone, taken out of the script
        text = read(os.path.join(ROOT, "bin", "vorwatch"))
        body = text[text.index('BACKUP_CHECKS="${VORWATCH'):text.index("report_backups_text() {")]
        for setting, want in (("", 0), ("VORWATCH_BACKUP_CHECKS=true; ", 1)):
            script = setting + 'DIR=%s; _helper_bin() { echo %s; }; _with_conf() { "$@"; }; alert() { echo "A: $*"; }\n%s\ncheck_backups; check_backups' % (
                self.at("data"), os.path.abspath(TOOL), body)
            r = subprocess.run(["bash", "-c", script], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            self.assertEqual(r.stdout.count("A: BACKUP-WATCH: HIGH - any (marker): last backup"), want, r.stdout)


if __name__ == "__main__":
    unittest.main()
