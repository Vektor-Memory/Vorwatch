#!/usr/bin/env python3
"""scheduled jobs that stopped or fail, each beside a healthy twin. A made-up root folder and a stand-in systemctl only."""
import datetime
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from importlib.machinery import SourceFileLoader

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
J = SourceFileLoader("jobs1", os.path.join(BIN, "vorwatch-jobs")).load_module()
HOUR = 3600


def utc(t):
    return time.strftime("%a %Y-%m-%d %H:%M:%S UTC", time.gmtime(t))


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name
        # noon, so that "last night" is the same day whenever the test runs
        self.now = datetime.datetime.now().replace(hour=12, minute=0, second=0, microsecond=0).timestamp()
        self.write("proc/uptime", "864000.0 1.0\n")
        self.write("proc/1/comm", "init\n")
        self.write("proc/9/comm", "cron\n")
        self.write("etc/debian_version", "13\n")
        os.environ["VORWATCH_JOBS_CONFIG"] = os.path.join(self.root, "jobs.json")
        self.addCleanup(os.environ.pop, "VORWATCH_JOBS_CONFIG", None)

    def write(self, rel, text, mode=0o644):
        path = os.path.join(self.root, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", newline="\n") as f:
            f.write(text)
        os.chmod(path, mode)
        return path

    def look(self, *jobs, **top):
        """(problems, notes, not known) for these entries"""
        os.chmod(self.write("jobs.json", json.dumps(dict({"jobs": list(jobs)}, **top))), 0o600)
        run = J.vwp.Run()
        run.sys_root = self.root
        real, now = time.time, self.now
        J.time.time = lambda: now
        try:
            J.scan(run)
        finally:
            J.time.time = real
        self.keys = [k for k, _ in run.keys]
        return [f[3] for f in run.finds], run.stats, [m for _, m in run.errors]

    def syslog(self, *lines, **more):
        """(hours ago, process, text) as a log with iso times, written to now"""
        text = "".join("%s host CRON[%s]: %s\n" % (datetime.datetime.fromtimestamp(self.now - h * HOUR).strftime("%Y-%m-%dT%H:%M:%S"), pid, t) for h, pid, t in lines)
        path = self.write("var/log/syslog", text)
        end = self.now - more.get("quiet", 0) * HOUR
        os.utime(path, (end, end))


class Settings(Base):
    def test_bad_entries_are_refused_and_the_rest_is_checked(self):
        self.write("ok", "")
        os.utime(os.path.join(self.root, "ok"), (self.now, self.now))
        finds, notes, unknown = self.look({"name": "a", "marker": "/ok", "max_age_hours": 2}, {"name": "b", "command": "rm -rf /"}, {"name": "c"},
                                          {"name": "d", "timer": "--now.timer"}, {"name": "e", "marker": "/ok"}, {"name": "a", "marker": "/ok", "max_age_hours": 2}, 7)
        self.assertEqual((finds, len(notes), len(unknown)), ([], 1, 6))
        self.assertIn("commands are never run", unknown[0])

    @unittest.skipIf(os.name == "nt", "file modes")
    def test_a_settings_file_others_can_write_is_not_used(self):
        path = self.write("jobs.json", '{"jobs": [{"name": "a", "marker": "/ok", "max_age_hours": 2}]}')
        os.chmod(path, 0o666)
        with self.assertRaises(J.Problem):
            J.settings()

    def test_missing_settings_are_said(self):
        run = J.vwp.Run()
        J.scan(run)
        self.assertIn("not set up", run.errors[0][1])


class Marker(Base):
    def mark(self, hours):
        path = self.write("var/ok", "")
        os.utime(path, (self.now - hours * HOUR,) * 2)
        return self.look({"name": "sync", "marker": "/var/ok"}, max_age_hours=26)

    def test_age(self):
        self.assertEqual(self.mark(25)[0], [])
        self.assertIn("no good run for 27 hours", self.mark(27)[0][0])
        self.assertIn("dated in the future", self.mark(-5)[0][0])

    def test_missing(self):
        self.assertIn("does not exist", self.look({"name": "s", "marker": "/none", "max_age_hours": 1})[0][0])


class Cron(Base):
    JOB = {"name": "clean", "cron": "/opt/clean.sh"}

    def table(self, text="0 3 * * * root /opt/clean.sh >/dev/null 2>&1\n", path="etc/cron.d/clean", mode=0o644):
        self.write(path, text, mode)

    def test_started_last_night_is_quiet(self):
        self.table()
        self.syslog((40, 5, "(root) CMD (/opt/clean.sh >/dev/null 2>&1)"), (9, 71, "(root) CMD (/opt/clean.sh >/dev/null 2>&1)"))
        finds, notes, unknown = self.look(self.JOB)
        self.assertEqual((finds, unknown), ([], []))
        self.assertIn("started ", notes[0])

    def test_did_not_start_last_night(self):
        self.table()
        self.syslog((33, 5, "(root) CMD (/opt/clean.sh >/dev/null 2>&1)"), (2, 71, "(root) CMD (/opt/other.sh)"))
        self.assertIn("did not start when it was due", self.look(self.JOB)[0][0])

    def test_a_failed_run_and_a_later_good_one(self):
        self.table()
        bad = [(9, 71, "(root) CMD (/opt/clean.sh)"), (8.9, 70, "(CRON) error (grandchild #71 failed with exit status 3)")]
        self.syslog(*bad)
        self.assertIn("exit code 3", self.look(self.JOB)[0][0])
        self.assertEqual(self.keys, ["failed:clean"])
        self.syslog(*(bad + [(1, 90, "(root) CMD (/opt/clean.sh)")]))
        self.assertEqual(self.look(self.JOB)[0], [])

    def test_a_log_that_does_not_reach_back_is_not_called_a_miss(self):
        self.table()
        self.syslog((2, 71, "(root) CMD (/opt/other.sh)"))
        finds, _, unknown = self.look(self.JOB)
        self.assertEqual(finds, [])
        self.assertIn("does not cover", unknown[0])
        self.syslog((40, 71, "(root) CMD (/opt/other.sh)"), quiet=20)     # and one that stopped being written
        self.assertEqual((self.look(self.JOB)[0], len(self.look(self.JOB)[2])), ([], 1))

    def test_a_server_that_was_off_is_not_a_miss(self):
        self.table()
        self.write("proc/uptime", "7200.0 1.0\n")
        self.syslog((40, 71, "(root) CMD (/opt/other.sh)"), (1, 72, "(root) CMD (/opt/other.sh)"))
        finds, notes, unknown = self.look(self.JOB)
        self.assertEqual((finds, unknown), ([], []))
        self.assertIn("before this server started", notes[0])

    def test_line_gone_or_commented_out(self):
        self.syslog((9, 71, "(root) CMD (/opt/clean.sh)"))
        self.assertIn("no cron line holds", self.look(self.JOB)[0][0])
        self.table("# 0 3 * * * root /opt/clean.sh\n")
        self.assertIn("commented out", self.look(self.JOB)[0][0])
        self.table("# 0 3 * * * root /opt/clean.sh\n0 3 * * * root /opt/clean.sh\n")
        self.assertEqual(self.look(self.JOB)[0], [])

    def test_user_tables_and_the_user_setting(self):
        self.table("0 3 * * * /opt/clean.sh\n", "var/spool/cron/crontabs/ann", 0o600)
        self.syslog((9, 71, "(ann) CMD (/opt/clean.sh)"))
        self.assertEqual(self.look(dict(self.JOB, user="ann"))[0], [])
        self.assertIn("no cron line", self.look(dict(self.JOB, user="bob"))[0][0])
        self.syslog((40, 70, "(bob) CMD (/opt/clean.sh)"), (9, 71, "(bob) CMD (/opt/clean.sh)"))     # another account's run is not ann's
        self.assertIn("did not start", self.look(self.JOB)[0][0])

    def test_files_debian_cron_passes_over(self):
        self.syslog((9, 71, "(root) CMD (/opt/clean.sh)"))
        self.table(path="etc/cron.d/clean.cron")
        self.assertIn("file name there", self.look(self.JOB)[0][0])
        os.unlink(os.path.join(self.root, "etc", "cron.d", "clean.cron"))
        self.table("0 3 * * * root /opt/clean.sh")
        self.assertIn("no line end", self.look(self.JOB)[0][0])
        if os.name != "nt":
            self.table(mode=0o666)
            self.assertIn("only root may write", self.look(self.JOB)[0][0])
        os.unlink(os.path.join(self.root, "etc", "debian_version"))     # other systems accept the name
        self.table(path="etc/cron.d/clean.cron")
        self.assertEqual([f for f in self.look(self.JOB)[0] if "name" in f], [])

    def test_cron_not_running(self):
        self.table()
        self.syslog((9, 71, "(root) CMD (/opt/clean.sh)"))
        self.write("proc/9/comm", "sshd\n")
        self.assertIn("cron itself is not running", self.look(self.JOB)[0][0])

    @unittest.skipIf(os.name == "nt", "file modes")
    def test_daily_folder(self):
        job = {"name": "rotate", "cron": "/etc/cron.daily/rotate"}
        self.write("etc/crontab", "25 6 * * * root cd / && run-parts --report /etc/cron.daily\n")
        self.syslog((40, 5, "(root) CMD (cd / && run-parts --report /etc/cron.daily)"), (5.5, 6, "(root) CMD (cd / && run-parts --report /etc/cron.daily)"))
        self.assertIn("does not exist", self.look(job)[0][0])
        self.write("etc/cron.daily/rotate", "#!/bin/sh\n", 0o644)
        self.assertIn("not executable", self.look(job)[0][0])
        self.write("etc/cron.daily/rotate", "#!/bin/sh\n", 0o755)
        self.assertEqual(self.look(job)[0], [])
        self.write("etc/cron.daily/rotate.sh", "#!/bin/sh\n", 0o755)
        self.assertIn("passed over", self.look(dict(job, cron="/etc/cron.daily/rotate.sh"))[0][0])
        for days, late in ((1, False), (6, True)):
            self.write("var/spool/anacron/cron.daily", datetime.datetime.fromtimestamp(self.now - days * 86400).strftime("%Y%m%d\n"))
            self.assertEqual(bool(self.look(job)[0]), late)

    def test_log_formats(self):
        for line in ("Jan  5 03:00:01 h CRON[7]: (root) CMD (/a.sh)", "2026-01-05T03:00:01.12+00:00 h CROND[7]: (root) CMD (/a.sh)",
                     "2026-01-05T03:00:01+0000 h CRON[7]: (root) CMD (/a.sh)", "Jan  5 03:00:01 h cron.info crond[2]: USER root pid   7 cmd /a.sh"):
            starts = J.read_cron_log([line], time.time())[0]
            self.assertEqual([s[1:] for s in starts], [("7", "root", "/a.sh")], line)
        self.assertEqual(J.read_cron_log(["Jan  5 03:00:01 h app[7]: cron (root) CMD (/a.sh)"], time.time())[0], [])     # another program's words

    def test_when_it_was_due(self):
        self.assertIsNone(J.due("0 3 */2 * 1", self.now))     # read differently from one cron to the next
        self.assertIsNone(J.due("@reboot", self.now))
        self.assertEqual(self.now - J.due("@daily", self.now)[0], 12 * HOUR)
        self.assertEqual(self.now - J.due("*/5 * * * *", self.now)[0], 600)


class Timer(Base):
    def setUp(self):
        Base.setUp(self)
        self.units = {"a.timer": {"LoadState": "loaded", "ActiveState": "active", "SubState": "waiting", "UnitFileState": "enabled",
                                  "LastTriggerUSec": utc(self.now - 5 * HOUR), "Unit": "a.service"},
                      "a.service": {"LoadState": "loaded", "ActiveState": "inactive", "Result": "success", "ExecMainStatus": "0",
                                    "ExecMainStartTimestamp": utc(self.now - 5 * HOUR), "ExecMainExitTimestamp": utc(self.now - 5 * HOUR)}}
        real = J.show
        J.show = lambda unit, wanted: dict({"LoadState": "not-found"}, **self.units.get(unit, {}))
        self.addCleanup(setattr, J, "show", real)

    def case(self, unit=None, **more):
        self.setUp()
        self.units.get(unit, {}).update(more)
        return self.look({"name": "report", "timer": "a.timer", "max_age_hours": 26})

    def test_states(self):
        self.assertEqual(self.case()[0], [])
        old = utc(self.now - 90 * HOUR)
        for words, unit, change in (
                ("not running", "a.timer", {"ActiveState": "inactive", "SubState": "dead"}),
                ("does not exist", "a.timer", {"LoadState": "not-found"}),
                ("masked", "a.timer", {"LoadState": "masked"}),
                ("no next run", "a.timer", {"SubState": "elapsed"}),
                ("last run failed (exit-code 2)", "a.service", {"Result": "exit-code", "ExecMainStatus": "2"}),
                ("last run failed (timeout)", "a.service", {"Result": "timeout"}),
                ("cannot be started", "a.service", {"LoadState": "not-found"}),
                ("no good run for 3 days", "a.service", {"ExecMainExitTimestamp": old, "ExecMainStartTimestamp": old}),
                ("has not ended", "a.service", {"ActiveState": "activating", "ExecMainStartTimestamp": old, "ExecMainExitTimestamp": ""})):
            finds = self.case(unit, **change)[0]
            self.assertEqual(len(finds), 1, words)
            self.assertIn(words, finds[0])

    def test_quiet_twins(self):
        recent = utc(self.now - HOUR)
        self.assertEqual(self.case("a.service", ActiveState="activating", ExecMainStartTimestamp=recent, ExecMainExitTimestamp="")[0], [])
        self.assertIn("not enabled", " ".join(self.case("a.timer", UnitFileState="disabled")[1]))
        # just after a restart systemd has no record of a run: that is not a miss
        self.units["a.timer"]["LastTriggerUSec"] = "n/a"
        self.units["a.service"].update(ExecMainExitTimestamp="", ExecMainStartTimestamp="")
        job = {"name": "report", "timer": "a.timer", "max_age_hours": 26}
        self.assertIn("no run since this server started", self.look(job)[0][0])
        self.write("proc/uptime", "7200.0 1.0\n")
        self.assertEqual(self.look(job)[0], [])


@unittest.skipIf(os.name == "nt", "runs the shell program")
class Program(Base):
    """the real program and vorwatch's own alert step"""

    def test_reads_systemctl_and_only_reads(self):
        fake = self.write("bin/systemctl", "#!/bin/sh\necho \"$@\" >> '%s/calls'\necho LoadState=loaded\necho ActiveState=failed\n" % self.root, 0o755)
        self.write("jobs.json", json.dumps({"jobs": [{"name": "report", "timer": "a.timer"}]}), 0o600)
        env = dict(os.environ, PATH=os.path.dirname(fake) + ":" + os.environ["PATH"], VORWATCH_SYS_ROOT=self.root)
        out = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-jobs"), "--alerts"], env=env, stdout=subprocess.PIPE, text=True).stdout
        self.assertIn("ALERT\toff:report\treport: a.timer is not running (failed)", out)
        with open(os.path.join(self.root, "calls")) as f:
            self.assertEqual([line.split()[0] for line in f], ["show"])

    def test_told_once_and_again_after_a_day(self):
        script = r'''V=$1; DIR=$2; LOG=$DIR/log; : > "$LOG"
fn() { sed -n "/^$1() *{/,/^}/p" "$V"; }
eval "$(fn _tell_new)"; eval "$(fn check_jobs)"
alert() { echo "$1" >> "$LOG"; }; _save_state() { printf '%s' "$2" > "$1"; }
bad=$'OK\tself-test\nALERT\tfailed:a\ta: failed'
_tell_new jobs JOB-WATCH: "$bad"; _tell_new jobs JOB-WATCH: "$bad"
_tell_new jobs JOB-WATCH: $'OK\tself-test'; _tell_new jobs JOB-WATCH: "$bad"
grep -c . "$LOG"
printf '%s\tfailed:a\n' "$(( $(date +%s) - 90000 ))" > "$DIR/once-jobs.txt"
_tell_new jobs JOB-WATCH: "$bad"; grep -c . "$LOG"
_tell_new jobs JOB-WATCH: ""; _tell_new jobs JOB-WATCH: ""; grep -c "not checked" "$LOG"
_helper_bin() { echo called >> "$DIR/called"; }; JOB_CHECKS=false; check_jobs; ls "$DIR/called" 2>/dev/null; true
'''
        out = subprocess.run(["bash", "-c", script, "t", os.path.join(BIN, "vorwatch"), self.root], stdout=subprocess.PIPE, text=True).stdout
        self.assertEqual(out.split(), ["1", "2", "1"])     # and off by default: nothing was called


if __name__ == "__main__":
    unittest.main()
