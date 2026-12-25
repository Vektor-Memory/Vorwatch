#!/usr/bin/env python3
"""server-check findings: data folder from the environment, full disk, setuid walk once a day, dropped files once"""
import os
import subprocess
import unittest

from test_fuzzfix import BIN, Base, write


@unittest.skipIf(os.name == "nt", "runs the shell functions of a Linux server tool")
class Ops(Base):
    def test_environment_data_folder_wins(self):
        conf = write(self.t + "/conf", 'VORWATCH_DIR="%s/other"\n' % self.t)
        os.chmod(conf, 0o600)
        env = dict(self.env, VORWATCH_CONFIG=conf)
        script = 'eval "$(sed \'/^case "${1:-help}" in$/,$d\' "$0")"; echo "$DIR"'
        r = subprocess.run(["bash", "-c", script, BIN + "/vorwatch"], capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(r.stdout.strip().splitlines()[-1], env["VORWATCH_DIR"], r.stderr)

    def test_state_that_cannot_be_written_is_kept_and_said(self):
        write(self.t + "/d/s.txt", "old\n")
        os.makedirs(self.t + "/d/s.txt.new")          # the new copy cannot be written
        out = self.sh('compare_state "$DIR/s.txt" "a new line" X >/dev/null; echo "$STATE_WRITE_FAILED"; cat "$DIR/s.txt"')
        self.assertEqual(out.split(), ["s.txt", "old"])

    def test_home_is_walked_once_a_day(self):
        script = ('SUID_ROOTS="/usr /home"; find() { case "$*" in *-mmin*) return 0;; esac; echo "$*" >> "$DIR/calls"; '
                  'case "$*" in */home*) echo /home/u/s;; esac; echo /usr/bin/x; }\ncheck_suid; check_suid; command cat "$DIR/calls"')
        out = self.sh(script)
        self.assertNotIn("ALERT", out)
        first, second = [l for l in out.splitlines() if "-perm" in l]
        self.assertIn("/home", first)
        self.assertNotIn("/home", second)

    def test_dropped_files_are_said_once(self):
        os.makedirs(self.t + "/drop")
        script = ('DROPPER_PATHS="%s/drop"; DROPPER_SCAN=true\nfind() { command cat "$DIR/list"; }\n'
                  'echo /tmp/a > "$DIR/list"; check_dropper_files; echo -; check_dropper_files; echo -; '
                  'echo /tmp/b >> "$DIR/list"; check_dropper_files') % self.t
        one, two, three = self.sh(script).split("-\n")
        self.assertIn("/tmp/a", one)
        self.assertNotIn("ALERT", two)
        self.assertIn("/tmp/b", three)
        self.assertNotIn("/tmp/a", three)


if __name__ == "__main__":
    unittest.main()
