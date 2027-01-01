"""A list of made-up keys does not raise its passwords, and a program's private sign-in file is LOW, not MEDIUM."""
import importlib.machinery
import importlib.util
import os
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_loader = importlib.machinery.SourceFileLoader("s2", os.path.join(ROOT, "bin", "vorwatch-secrets2"))
s2 = importlib.util.module_from_spec(importlib.util.spec_from_loader("s2", _loader))
_loader.exec_module(s2)

AZ = "abcdefghijklmnopqrstuvwxyz"
FAKES = ["ex('a', 'ghp_" + AZ + "0123456789'),", "ex('b', 'npm_" + AZ + "0123456789'),", "ex('c', 'sk_live_" + AZ[:24] + "0123'),"]
REAL = "ex('d', 'ghp_" + "q7Rk2ZtVw9LmX4bNc8HsJ1dPf6GyA3uEoT5i" + "'),"
URL = "ex('e', 'postgres://app:%s@db.corp-internal.net:5432/prod')," % ("Zk8vQ" + "27Lm!pR")


def run_report(rows, where="/x/a.js", packed=True):
    run = s2.vwp.Run()
    text = "\n".join(rows)
    got, firm = s2.member_hits("lib/a.js", text)
    s2.report(run, where, "lib/a.js", text, sorted(got.items()), firm, packed)
    return {(f[2].rsplit(":", 1)[1], f[1], "extra" if len(f) > 6 else "default") for f in run.finds}


class Specimens(unittest.TestCase):
    def test_password_in_a_list_of_fakes(self):
        self.assertIn(("4", "LOW", "extra"), run_report(FAKES + [URL]))

    def test_one_real_key_ends_it(self):
        self.assertIn(("5", "MEDIUM", "default"), run_report(FAKES + [REAL, URL]))

    def test_password_alone(self):
        self.assertIn(("1", "MEDIUM", "default"), run_report([URL]))


@unittest.skipUnless(os.name == "posix", "file modes")
class Store(unittest.TestCase):
    def grade(self, name, mode):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, name)
            os.makedirs(os.path.dirname(path))
            with open(path, "w", encoding="utf-8") as f:
                f.write(URL + "\n")
            os.chmod(path, mode)
            if os.stat(path).st_mode & 0o777 != mode:
                self.skipTest("this file system keeps no modes")
            return {(s, t) for _, s, t in run_report([URL], path, False)}

    def test_private_store(self):
        self.assertEqual(self.grade(".pm2/dump.pm2", 0o600), {("LOW", "extra")})

    def test_settings_file_only_its_owner_reads(self):
        for name in ("app/.env", "app/.env.production", "app/docker-compose.yml", "app/ecosystem.config.js", "app/ecosystem-hook.config.js"):
            self.assertEqual(self.grade(name, 0o600), {("LOW", "extra")}, name)
            self.assertEqual(self.grade(name, 0o640), {("MEDIUM", "default")}, name)
        for name in ("app/.env.pre-draft", "app/main.py", "backups/app/.env", "app-old/x/.env", "env-backup/.env"):    # a copy, or code
            self.assertEqual(self.grade(name, 0o600), {("MEDIUM", "default")}, name)

    def test_settings_file_in_git_is_not_private(self):
        with tempfile.TemporaryDirectory() as d:
            env = os.path.join(d, "srv", ".env")
            os.makedirs(os.path.dirname(env))
            open(env, "w").close()
            os.chmod(env, 0o600)
            if os.stat(env).st_mode & 0o77:
                self.skipTest("this file system keeps no modes")
            self.assertEqual(s2.private_store(env), "settings")
            os.mkdir(os.path.join(d, ".git"))
            self.assertEqual(s2.private_store(env), "settings")
            for index, want in ((b"DIRC\0\0\0\2..other\0", "settings"), (b"DIRC\0\0\0\2..srv/.env\0", ""),
                                (b"DIRC\0\0\0\4..other\0", ""), (b"junk", "")):
                with open(os.path.join(d, ".git", "index"), "wb") as f:
                    f.write(index)
                self.assertEqual(s2.private_store(env), want, index)

    def test_readable_store_or_another_copy(self):
        self.assertEqual(self.grade(".pm2/dump.pm2", 0o644), {("MEDIUM", "default")})
        self.assertEqual(self.grade(".pm2/dump.pm2.bak-20261221", 0o600), {("MEDIUM", "default")})


if __name__ == "__main__":
    unittest.main()
