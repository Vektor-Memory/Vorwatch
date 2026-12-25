"""DB_PASS, hf_ and npm_ values are masked by every redactor; ordinary words are left alone. Values are made up."""
import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
failed = []


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


def check(name, ok, seen=""):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)
        print("      %r" % (seen,))


value = "Zq9vLm2" + "pTr4Xk8w"
hf, npm = "hf_" + "aB3d" * 9, "npm_" + "cD5f" * 9
lines = [("DB_PASS=" + value, value), ("export PGPASS='%s'" % value, value), ("SMTP_PASS: " + value, value),
         ('{"db_pass": "%s"}' % value, value), ("login used " + hf, hf), ("publish used " + npm, npm)]
cloud = load("vorwatch-cloud")
redactors = [("alerts", cloud.redact_secrets), ("chat and model", cloud.redact),
             ("findings", load("vorwatch-gcommon").redact), ("mcp", load("vorwatch-mcp").redact)]
for who, redact in redactors:
    for text, secret in lines:
        out = redact(text)
        check("%s: %s" % (who, text.split(secret)[0].strip()), secret not in out, out)
    for text in ("compass: north12", "tests passed: 1234", "PASS tests/test_redact.py", "PGPASSFILE is not set"):
        check("%s keeps: %s" % (who, text), redact(text) == text, redact(text))
# the command every shell channel pipes through (email, Slack, Telegram, webhook)
r = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-cloud"), "scrub"], input="\n".join(t for t, _ in lines),
                   capture_output=True, text=True, timeout=60)
check("scrub command", r.returncode == 0 and not any(s in r.stdout for s in (value, hf, npm)), r.stdout + r.stderr)
# review findings: a sample-looking user name does not hide a password; a cut file says so
app = load("vorwatch-appscan")
url = "postgres://example_svc:" + value + "@db.internal/x"
check("password found under a sample user name", "password in a URL" in app.secret_kinds(url), app.secret_kinds(url))
check("a sample password is still ignored", not app.secret_kinds("postgres://app:example123@db.internal/x"))
pc = load("vorwatch-pcommon")
with tempfile.TemporaryDirectory() as d:
    big = os.path.join(d, "big.json")
    with open(big, "wb") as f:
        f.write(b"\0" + b"a" * (3 << 20))
    run = pc.Run()
    run.read(big, "secrets")
    check("a cut file is said to be partly checked", any("only its start" in str(e) for e in run.errors), run.errors)
sys.exit(1 if failed else 0)
