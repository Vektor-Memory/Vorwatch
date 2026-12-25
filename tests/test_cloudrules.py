"""Data-driven cloud checks against a fake CLI. No cloud is contacted."""
import json
import os
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "..", "bin")
TMP = tempfile.mkdtemp(prefix="vwrules-")
with open(os.path.join(BIN, "vorwatch-cloudrules.json"), encoding="utf-8") as f:
    DATA = json.load(f)
with open(os.path.join(HERE, "fixtures_cloudrules.json"), encoding="utf-8") as f:
    FIX = json.load(f)
FAKE = os.path.join(TMP, "fake.py")
with open(FAKE, "w") as f:
    f.write('''import json, os, sys
line = " ".join(sys.argv[1:])
open(os.environ["FAKE_LOG"], "a").write(line + "\\n")
mode = os.environ.get("FAKE_MODE", "")
if mode == "denied":
    sys.stderr.write("An error occurred (AccessDenied) for user SECRETNAME\\n")
    sys.exit(254)
if mode == "shape":
    print('{"surprise": 1}')
    sys.exit(0)
table = json.load(open(os.environ["FAKE_ANSWERS"]))
for cmd in sorted(table, key=len, reverse=True):
    if line == cmd or line.startswith(cmd + " "):
        print(json.dumps(table[cmd]))
        break
else:
    sys.exit(2)
''')
if os.name == "nt":  # Windows runs the fake .py CLI only when PATHEXT lists it
    os.environ["PATHEXT"] = os.environ.get("PATHEXT", ".EXE") + ";.PY"
os.chmod(FAKE, 0o755)   # Linux looks for a program only among executable files
ENV = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", VORWATCH_CLOUD_CONF=os.path.join(TMP, "cloud.conf"),
           VORWATCH_CLOUD_LEDGER=os.path.join(TMP, "ledger.jsonl"), FAKE_LOG=os.path.join(TMP, "cli.log"),
           VORWATCH_AWS_CLI=FAKE, VORWATCH_AZURE_CLI=FAKE, VORWATCH_GCP_CLI=FAKE, VORWATCH_GCP_PROJECT="my-project-1")
for k in ("VORWATCH_OFFLINE", "VORWATCH_AWS_REGIONS", "VORWATCH_AZURE_SUBSCRIPTION"):
    ENV.pop(k, None)
failed = []


def check(name, ok, got=""):
    print(("PASS " if ok else "FAIL ") + name)
    if not ok:
        failed.append(name)
        print(str(got)[-1500:])


def run(script, *args, **env):
    r = subprocess.run([sys.executable, os.path.join(BIN, script)] + list(args), capture_output=True, text=True, env=dict(ENV, **env), timeout=600)
    return r.stdout + r.stderr


out = run("vorwatch-cloudrules", "aws")
check("off by default, nothing called", "not run" in out and not os.path.exists(ENV["FAKE_LOG"]), out)
for p in ("aws", "azure", "gcp"):
    run("vorwatch-cloud", "on", p + "-posture")
    rules = [r for r in DATA["rules"] if DATA["sources"][r["source"]]["provider"] == p]
    full = "%d of %d fully" % (len(rules), len(rules))
    for i, mode in enumerate(("bad", "clean")):
        answers = os.path.join(TMP, "%s-%s.json" % (p, mode))
        with open(answers, "w") as f:
            json.dump({s["cmd"]: FIX[n][i] for n, s in DATA["sources"].items() if s["provider"] == p}, f)
        out = run("vorwatch-cloudrules", p, FAKE_ANSWERS=answers)
        finds = [l for l in out.splitlines() if l.startswith("FIND\t")]
        if mode == "bad":
            missed = [r["id"] for r in rules if not any(r["title"] in l and DATA["sources"][r["source"]]["label"] in l for l in finds)]
            check("%s: all %d checks fire" % (p, len(rules)), not missed and len(finds) == len(rules) and "ERR\t" not in out, (missed, len(finds), out))
        else:
            check("%s: clean account is quiet" % p, not finds and "ERR\t" not in out and full in out, out)
    out = run("vorwatch-cloudrules", p, FAKE_MODE="denied")
    check("%s: refusal is not checked, message not repeated" % p, "FIND\t" not in out and "0 of %d fully" % len(rules) in out
          and "not checked" in out and "SECRETNAME" not in out, out)
    out = run("vorwatch-cloudrules", p, FAKE_MODE="shape")
    check("%s: unexpected answer never counts as clean" % p, full not in out and "ERR\t" in out, out)
with open(ENV["FAKE_LOG"]) as f:
    calls = f.read().splitlines()
with open(ENV["VORWATCH_CLOUD_LEDGER"]) as f:
    check("every call is in the ledger", len(f.read().splitlines()) == len(calls), len(calls))
verbs = {s["cmd"].split()[-1].split("-")[0] for s in DATA["sources"].values()}
check("only read verbs", verbs <= {"get", "list", "describe", "show"}, verbs)
sys.exit(1 if failed else 0)
