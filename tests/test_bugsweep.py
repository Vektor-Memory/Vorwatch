"""bugs from the 2026-12-25 sweep: silent failures, repeated alerts, hangs. No network."""
import importlib.machinery
import importlib.util
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
with open(os.path.join(BIN, "vorwatch"), encoding="utf-8") as _f:
    SCRIPT = _f.read().replace("\r\n", "\n")


def load(name):
    loader = importlib.machinery.SourceFileLoader("sweep_" + name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


def func(name):
    return re.search(r"(?ms)^%s\(\) \{.*?^\}" % name, SCRIPT).group(0)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def put(self, name, text):
        path = os.path.join(self.tmp, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        return path


@unittest.skipIf(os.name == "nt", "runs the script's shell functions")
class Shell(Base):
    def sh(self, names, body):
        script = 'DIR="%s"\nalert() { echo "ALERT $1"; }\nok() { echo "[OK] $*"; }\n' % self.tmp
        script += "\n".join(func(n) for n in names) + "\n" + body
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60)

    def test_permission_scan_needs_no_sudo_program(self):
        r = self.sh(["check_perms"], 'sudo() { [ "$1" = -n ] && shift; "$@"; }\ntimeout() { shift; "$@"; }\n'
                    'find() { echo /etc/ww.conf; }\ncompare_state() { echo "FOUND $2"; }\n'
                    'PERMS_CHECKS=true PERMS_HOURS=24 PERMS_SKIP=""\ncheck_perms')
        self.assertIn("FOUND /etc/ww.conf", r.stdout, r.stderr)

    def test_install_without_crontab_does_not_say_ok(self):
        r = self.sh(["cmd_install"], "PATH=/nonexistent\nreadlink() { echo /x; }\ncmd_install")
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("[OK]", r.stdout)

    def test_changed_critical_file_is_seen_without_diff(self):
        self.put("baseline.txt", "## file_hashes\naaa  /etc/x\n")
        r = self.sh(["_save_state", "_alert_once", "check_file_integrity"], 'BASELINE="$DIR/baseline.txt"\ndiff() { return 127; }\n'
                    'hash_critical_files() { echo "bbb  /etc/x"; }\ncheck_file_integrity')
        self.assertIn("> /etc/x bbb", r.stdout, r.stderr)

    def test_start_up_files_are_listed_once_when_a_folder_is_missing(self):
        for name, path in (("check_persistence", "PERSIST"), ("check_suid", "SUID")):
            r = self.sh([name], 'sudo() { shift; "$@"; }\nfind() { echo "h  /etc/a"; return 1; }\n'
                        'compare_state() { echo "$2"; }\n%s_STATE=x\nSUID_ROOTS=/x SUID_FULL_HOURS=24\n%s' % (path, name))
            self.assertEqual(r.stdout.count("/etc/a"), 1, r.stdout)

    def test_a_full_disk_alerts_once_until_it_has_room_again(self):
        df = 'df() { printf "h\\na b c d %s /data\\n" "$P"; }\nDISK_WARN_PCT=90\n'
        r = self.sh(["_save_state", "check_disk_space"], df + "STATE_WRITE_FAILED=; P=95%; check_disk_space; check_disk_space; "
                    "P=10%; check_disk_space; P=96%; check_disk_space")
        self.assertEqual(r.stdout.count("DISK-WATCH"), 2, r.stdout + r.stderr)

    def test_missing_programs_are_listed_as_not_checked(self):
        os.symlink(sys.executable, os.path.join(self.tmp, "python3"))
        r = self.sh(["_gaps"], 'PATH="$DIR"\n_helper_bin() { echo x; }\n_with_conf() { :; }\n_gaps')
        for name in ("ss", "ps", "curl"):
            self.assertIn(name + " is not installed", r.stdout)

    def test_only_checks_with_a_problem_keep_old_findings(self):
        r = self.sh(["_keep_checks"], "printf '%s\\n' 'APP-WATCH: env - /a: x' 'APP-WATCH: admin - /b: y' | "
                    "_keep_checks APP-WATCH admin")
        self.assertEqual(r.stdout.strip(), "APP-WATCH: admin - /b: y", r.stderr)

    def libs(self, output):
        self.put("scan.txt", output)
        return self.sh(["check_libraries"], 'LIB_SCAN=true LIB_HOURS=24 LIB_MAX_ALERTS=5 KEV_SCAN=false\n'
                       'LIB_ERRSTATE="$DIR/err" LIB_STATS="$DIR/stats" LIB_FINDINGS="$DIR/findings" LIB_STATE="$DIR/state"\n'
                       '_gate() { true; }\n_libgate() { true; }\nscan_libraries() { cat "$DIR/scan.txt"; }\n_cve_history() { [ "$2" = --not-checked ] || cat >/dev/null; }\n'
                       '_sev_rank() { echo 3; }\n_set_aside() { printf "%s\\n" "$1"; }\n_helper_bin() { :; }\n'
                       'LIB_MIN_SEVERITY=HIGH\ncheck_libraries')

    def test_one_unreadable_file_keeps_the_other_library_results(self):
        found = "FIND\tnpm\tlodash\t4.17.15\tGHSA-a\tHIGH\t4.18.0\t/srv/a/package-lock.json\t\n"
        r = self.libs("ERR\tcould not read /srv/b\n" + found + "OK\tcomplete\n")
        self.assertIn("lodash 4.17.15 has GHSA-a", r.stdout, r.stderr)
        self.assertIn("LIB-SCAN-ERROR", r.stdout)

    def test_a_library_scan_that_stopped_keeps_nothing(self):
        r = self.libs("ERR\tbatch query failed\n")
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "findings")), r.stderr)


class Python(Base):
    def test_a_folder_with_spaces_is_one_folder(self):
        folder = os.path.join(self.tmp, "my shop")
        os.makedirs(folder)
        app = load("vorwatch-appscan")
        self.assertEqual(app.existing(None, "env", folder), [folder])
        old = os.environ.get("VORWATCH_LIB_ROOTS")
        os.environ["VORWATCH_LIB_ROOTS"] = folder
        try:
            self.assertEqual(load("vorwatch-libscan").ROOTS, [folder])
        finally:
            os.environ.pop("VORWATCH_LIB_ROOTS")
            if old is not None:
                os.environ["VORWATCH_LIB_ROOTS"] = old

    def test_deep_and_skipped_folders_are_said(self):
        deep = os.path.join(self.tmp, *["d"] * 9)
        os.makedirs(deep)
        os.makedirs(os.path.join(self.tmp, "api.pre-prod"))
        common = load("vorwatch-pcommon")
        run = common.Run()
        list(run.walk(self.tmp, "env"))
        self.assertTrue(any("levels down were not checked" in m for _, m in run.errors), run.errors)
        lib = load("vorwatch-libscan")
        lib.ROOTS = [self.tmp]
        notes = []
        lib.walk_lockfiles(notes)
        if os.name != "nt":   # the depth is counted in "/": this scanner runs on Linux
            self.assertTrue(any("levels down" in n for n in notes), notes)
        self.assertTrue(any("look like backups" in n for n in notes), notes)

    def test_a_token_on_a_very_long_line_is_found(self):
        secrets = load("vorwatch-secrets2")
        token = "npm_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
        self.assertTrue(secrets.find(os.path.join(self.tmp, "min.js"), "x" * 5000 + ' "' + token + '"'))

    def test_an_old_cached_advisory_is_asked_again(self):
        lib = load("vorwatch-libscan")
        lib.get = lambda path: {"id": "GHSA-a", "withdrawn": "2026-01-01"}
        cache = {"GHSA-a": {"id": "GHSA-a"}}
        lib.fetch_details(cache, [("npm", "a", "1", "x", ["GHSA-a"])])
        self.assertIn("withdrawn", cache["GHSA-a"])

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs named pipes")
    def test_attest_and_image_refuse_a_pipe(self):
        pipe = os.path.join(self.tmp, "pipe")
        os.mkfifo(pipe)
        for tool in ("vorwatch-attest", "vorwatch-ociscan"):
            r = subprocess.run([sys.executable, "-I", os.path.join(BIN, tool), pipe], capture_output=True,
                               text=True, timeout=30)
            self.assertIn("not a regular file", r.stdout + r.stderr, tool)


if __name__ == "__main__":
    unittest.main()
