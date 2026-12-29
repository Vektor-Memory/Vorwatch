"""Round 31 part xb: the password in account SQL, which the second secret pass now lists, is masked wherever a
command line or a message quotes it (Tracee alerts, notify text, model prompts). Every value here is made up."""
import importlib.machinery, importlib.util, json, os, subprocess, sys, tempfile, unittest
sys.dont_write_bytecode = True
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(ROOT, "bin", name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


g, cloud = load("vorwatch-gcommon"), load("vorwatch-cloud")
PW = "Fk#" + "Pw9xQ2"
LINES = ("mysql -uroot -e \"CREATE USER u@'%%' IDENTIFIED BY '%s'\"" % PW,
         "CREATE USER app IDENTIFIED WITH mysql_native_password BY '%s';" % PW,
         "psql -c \"ALTER ROLE app WITH LOGIN PASSWORD '%s'\"" % PW,
         "psql -c \"CREATE USER app WITH PASSWORD '%s'\"" % PW,
         "sqlcmd -Q \"CREATE LOGIN app WITH PASSWORD = '%s'\"" % PW,
         '{"cmd": "CREATE USER a IDENTIFIED BY \\"%s\\""}' % PW)


class AccountSql(unittest.TestCase):
    def test_every_redactor(self):
        for line in LINES:
            for f in (g.redact, cloud.redact, cloud.redact_secrets, cloud.redact_more):
                out = f(line)
                self.assertNotIn(PW, out, (f.__name__, line))
                self.assertRegex(out, r"\[(?:redacted|secret)\]", (f.__name__, line))

    def test_plain_text_kept(self):
        for line in ("nosecret: also unset", "CREATE USER app IDENTIFIED BY '[redacted]';", "the user is identified by name"):
            self.assertEqual(g.redact(line), line)

    def test_tracee_alert(self):
        ev = {"eventName": "sched_process_exec", "processName": "mysql", "hostProcessId": 42,
              "metadata": {"Properties": {"Severity": 3, "signatureName": "exec", "signatureID": "TRC-X"}},
              "args": [{"name": "argv", "value": ["mysql", "-e", "CREATE USER u IDENTIFIED BY '%s';" % PW]}]}
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "t.log")
            with open(log, "w") as f:
                f.write(json.dumps(ev) + "\n")
            out = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "vorwatch-tracee"), log], capture_output=True,
                                 text=True, env=dict(os.environ, VORWATCH_DIR=d), timeout=60).stdout
        self.assertIn("IDENTIFIED BY", out)
        self.assertNotIn(PW, out)

    def test_long_line_quick(self):
        import time
        start = time.time()
        g.redact("create user x " * 20000 + "alter role " * 20000)
        self.assertLess(time.time() - start, 20)


if __name__ == "__main__":
    unittest.main()
