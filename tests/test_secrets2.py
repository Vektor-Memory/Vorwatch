"""Second secret pass. Planted values are built here from pieces; none is a real credential."""
import importlib.machinery
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-secrets2")
loader = importlib.machinery.SourceFileLoader("s2", TOOL)
s2 = importlib.util.module_from_spec(importlib.util.spec_from_loader("s2", loader))
loader.exec_module(s2)
failed = []
V = "k9Tq" + "2mZp" + "7Lw4" + "Xc8r"


def report(name, ok):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)


def check(name, path, text, want=True):
    report(name, bool(s2.find(path, text)) is want)


check("env file, no quotes", ".env", "SERVICE_TOKEN=%s\n" % V)
check("yaml", "a.yml", "  db_password: %s\n" % V)
check("prefixed name in code", "a.py", "STRIPE_SECRET_VALUE = \"%s\"\n" % V)
check("json", "a.json", "{\"clientSecret\": \"%s\"}\n" % V)
check("xml", "web.xml", "<password>%s</password>\n" % V)
check("header", "a.js", "h = {Authorization: 'Bearer %s'}\n" % (V + V))
check("connection string", "a.config", "c=\"Server=x;Password=%s;\"\n" % V)
check("command line", "a.sh", "sshpass -p %s ssh x\n" % V)
check("token format", "a.txt", "npm_" + "a1B2" * 9 + "\n")
for name, path, text in (
        ("typed declaration", "a.ts", "const apiKey: string = \"%s\"\n" % V), ("fallback value", "a.js", "k = process.env.API_KEY || \"%s\"\n" % V),
        ("missing-setting default", "a.py", "os.environ.get(\"DB_PASSWORD\", \"%s\")\n" % V),
        ("registry sign-in", ".npmrc", "//r.example.test/:_authToken=%s\n" % (V + V)),
        ("sign-in file", ".netrc", "machine h login u password %s\n" % V), ("container token format", "a.txt", "dckr_pat_" + "a1B" * 9 + "\n")):
    check(name, path, text)
check("no: a setting name as default", "a.py", "os.environ.get(\"DB_PASSWORD\", \"DATABASE_PASSWORD\")\n", False)
for name, path, text in (
        ("variable reference", ".env", "API_TOKEN=${API_TOKEN}\n"), ("placeholder", "a.py", "password = \"your-password-here\"\n"),
        ("code, not a value", "a.py", "token = self.config.get_token\n"), ("unquoted in code", "a.js", "const token = req.body2.tok3nValue\n"),
        ("about a secret", "a.py", "password_field = \"Pa55-input\"\n"), ("a word", "a.py", "secret = \"development\"\n"),
        ("a path", ".env", "SECRET_KEY_FILE=/run/secrets/k1Ab\n"), ("an ordinary name", "a.py", "monkey = \"%s\"\n" % V)):
    check("no: " + name, path, text, False)
check("password that reads like a word", "a.py", "password = \"%s\"\n" % ("zebra" + "crossing"))
check("master key", "a.yml", "master_key: %s\n" % V)
check("cnf file, no quotes", "my.cnf", "password=%s\n" % V)
for name, path, text in (
        ("stock word as password", "a.py", "password = \"password\"\n"), ("redacted message", "a.java", "sb.append(\"Password: \").append(x);\n"),
        ("public key token", "a.config", "<a publicKeyToken=\"%s\"/>\n" % V), ("documentation URL", "a.md", "postgres://user:password@db.internal/x\n"),
        ("expected test value", "a.cs", "string expectedPassword = \"%s\";\n" % V)):
    check("no: " + name, path, text, False)
rx = dict(s2._load("vorwatch-appscan").KEY_SHAPES)["password in a URL"]
report("URL password is found", bool(rx.search("postgres://svc:%s@db.internal/x" % V)))
report("URL written to show the shape is not", not any(rx.search(u) for u in (
    "postgres://user:password@dbhost/x", "http://u:%s@proxy.example.com" % V, "mongodb://USER:DB_PASSWORD@cluster0/x", "https://u:%s@hostname/x" % V)))
check("setter", "a.java", "data.setAppSecret(\"%s\");\n" % V)
check("container setting", "a.md", "docker run -e DB_PASSWORD=%s -d db\n" % V)
check("salt", "a.rb", "salt = \"%s\"\n" % V)
check("example file, no quotes", "app.env.example", "client_secret=%s\n" % V)
check("messaging key seed", "a.go", "k := \"%s\"\n" % ("SU" + "ABCD2345" * 7))
for name, path, text in (
        ("setter of a variable", "a.java", "data.setPassword(userInput);\n"), ("container setting from a variable", "a.sh", "docker run -e DB_PASSWORD=$PW db\n"),
        ("algorithm name", "a.py", "password_encryption = \"scram-sha-256\"\n"), ("form label", "a.js", "labelPassword: 'Passw0rd:',\n"),
        ("public API key", "a.json", "{\"publicApiKey\": \"%s\"}\n" % V), ("translated message", "a.js", "password: 'Entr\u00e9e-9x',\n")):
    check("no: " + name, path, text, False)
tmp = tempfile.mkdtemp(prefix="vwsec-")
with open(os.path.join(tmp, ".env"), "w") as f:
    f.write("X_TOKEN=%s\nAWS=%s\n" % (V, "AKIA" + "Q" * 16))
out = subprocess.run([sys.executable, TOOL], capture_output=True, text=True, env=dict(os.environ, VORWATCH_PAR_ROOTS=tmp)).stdout
shutil.rmtree(tmp)
report("command line finds it", ".env:1" in out)
report("value never printed", V not in out)
report("first pass lines left out", ".env:2" not in out)
check("no: analytics beacon token", "a.html", "<script data-cf-beacon='{\"token\": \"%s\"}'></script>\n" % V, False)

# local scoring: adds pairs the rules miss, drops weak guesses, stays in the extra tier
report("scoring adds a pair", s2.find("a.yml", "cookie: \"%s\"\n" % V) == [(1, s2.SCORED)])
report("scoring drops a weak guess", not s2.find("a.js", "client_secret=\"Abc123xy\"\n"))
report("scoring skips text files", not s2.find("a.txt", "cookie: \"%s\"\n" % V))
report("a scored value is extra tier", s2.SCORED not in s2.SURE)
firm = set()
s2.find("a.py", "h = {'Authorization': 'Bearer %s'}\n" % (V * 2), firm)
report("a header value is listed as usual", firm == {1})
firm = set()
s2.find("a.env", "STRIPE=%s\n" % ("sk_" + "test_" + V * 2), firm)
report("a test payment key stays extra tier", not firm)
check("setting a variable in code is still a rule", "a.py", "os.environ.setdefault(\"API_TOKEN\", \"%s\")\n" % V)

# one value written as several strings
TOKEN = "npm_" + "a1B2" * 9
check("a token split with a plus sign", "a.js", "const t = \"%s\" + \"%s\";\n" % (TOKEN[:20], TOKEN[20:]))
check("a token split over lines in brackets", "a.py", "NPM_TOKEN = (\n    \"%s\"\n    \"%s\"\n)\n" % (TOKEN[:20], TOKEN[20:]))
report("a split token is reported where it starts",
       [n for n, _ in s2.find("a.py", "x = 1\nNPM_TOKEN = (\n    \"%s\"\n    \"%s\"\n)\n" % (TOKEN[:20], TOKEN[20:]))] == [3])
check("ordinary split text is not a secret", "a.py", "message = (\n    \"the request could not be \"\n    \"completed, try again\"\n)\n", False)

# minified scripts are read for fixed formats and long random strings only
R = "q7Rf+Lm2x9Tz/Ab4Cd8Ef1Gh6Jk3Mn5Pq0St2UvW"
check("a token in a minified script", "a.min.js", "var c={k:\"%s\"};\n" % TOKEN)
firm = set()
report("a long random string in a minified script is extra tier",
       bool(s2.find("a.min.js", "var c={k:\"%s\"};\n" % R, firm)) and not firm)
check("a guess by name is not made in a minified script", "a.min.js", "var password=\"%s\";\n" % V, False)

# a capture hard-wrapped at a set width
row = "x" * (76 - 10) + " " + TOKEN
log = row[:76] + "\n" + row[76:] + " status=200\n"
check("a token wrapped across two log lines", "a.log", log)
check("source lines are not joined", "a.py", log, False)

# schedules, units and logs that every account can read
root = tempfile.mkdtemp(prefix="vwsys-")
for name, text in (("etc/cron.d/job", "* * * * * root sshpass -p %s ssh x\n" % V),
                   ("etc/systemd/system/a.service", "[Service]\nEnvironment=API_TOKEN=%s\n" % V),
                   ("var/log/app.log", "connect postgres://u:%s@db/x\nsession_token=%s\n" % (V, V)),
                   ("var/log/private.log", "npm_" + "a1B2" * 9 + "\n")):
    os.makedirs(os.path.dirname(os.path.join(root, name)), exist_ok=True)
    with open(os.path.join(root, name), "w") as f:
        f.write(text)
run = s2.vwp.Run()
run.sys_root, got = root.replace(os.sep, "/"), []
run.find = lambda check, sev, where, what, *rest: got.append((where.replace(os.sep, "/"), what))
s2.system_files(run, readable=lambda path, top, st: not path.endswith("private.log"))
shutil.rmtree(root)
text = "\n".join("%s %s" % g for g in got)
report("schedule, unit and log are reported", all(n in text for n in ("cron.d/job:1", "a.service:2", "app.log")))
report("a log only one account can read is left alone", "private.log" not in text)
report("system findings never hold the value", V not in text and len(got) == 3)
sys.exit(1 if failed else 0)
