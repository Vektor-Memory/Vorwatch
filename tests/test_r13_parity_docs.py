#!/usr/bin/env python3
"""Round 13 (parity rows and docs): an SBOM with one package under two spellings, Azure service tags in any case,
a container matched by its compose folder (G19), and the scoreboard rows that rest on saved live runs (16, 22, 26).
Offline; no key, model or download is used."""
import importlib.machinery
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
failed = 0


def report(what, ok, got=""):
    global failed
    print("%s  %s%s" % ("pass" if ok else "FAIL", what, "" if ok else "  got: %s" % str(got)[:400]))
    failed += 0 if ok else 1


def load(path, name):
    loader = importlib.machinery.SourceFileLoader(name, os.path.join(ROOT, path))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(module)
    return module


tmp = tempfile.mkdtemp(prefix="vw-r13-")
env = dict(os.environ, VORWATCH_DIR=os.path.join(tmp, "data"), VORWATCH_CONFIG=os.path.join(tmp, "none.conf"),
           VORWATCH_CLOUD_CONF=os.path.join(tmp, "cloud.conf"), VORWATCH_OFFLINE="true")
os.makedirs(env["VORWATCH_DIR"])

# --- SBOM: typing_extensions and typing-extensions are one package, so one component and an SBOM is written
sb = load("bin/vorwatch-sbom", "vw_sbom")
doc = sb.build({("PyPI", "typing_extensions", "4.16.0"), ("PyPI", "typing-extensions", "4.16.0"), ("PyPI", "Typing.Extensions", "4.16.0")}, {})
report("one component for one package under three spellings", len([c for c in doc["components"] if c["type"] == "library"]) == 1,
       [c["bom-ref"] for c in doc["components"]])
report("that SBOM passes its own format check", sb.check_bom(doc) == [], sb.check_bom(doc))
proj = os.path.join(tmp, "p")
for sub, name in (("a", "typing_extensions"), ("b", "typing-extensions")):
    os.makedirs(os.path.join(proj, sub))
    with open(os.path.join(proj, sub, "requirements.txt"), "w") as f:
        f.write("%s==4.16.0\n" % name)
out = subprocess.run([shutil.which("bash"), os.path.join(ROOT, "bin", "vorwatch"), "ci", proj, "--out", os.path.join(tmp, "out"), "--sbom"], env=env,
                     stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=600)
report("ci --sbom writes sbom.cdx.json for two spellings", os.path.isfile(os.path.join(tmp, "out", "sbom.cdx.json")),
       [l for l in (out.stdout + out.stderr).splitlines() if "SBOM" in l])

# --- templates: an Azure rule open to "internet" in lower case is open to everyone
tr = load("bin/vorwatch-tplrules", "vw_tplrules")
for word in ("Internet", "internet", "INTERNET", "any", "*", "0.0.0.0/0"):
    report("open to all: %r" % word, tr.open_to_all(word))
report("a private range is not open to all", not tr.open_to_all("10.0.0.0/8"))

# --- G19: a container is matched by its compose folder, with no bind mount
DOCKER = 'import json, sys\napps = json.load(open(%r))\nprint("\\n".join(a["Id"] for a in apps) if sys.argv[1] == "ps" else json.dumps(apps))\n'


def chains(compose):
    d = os.path.realpath(tempfile.mkdtemp(dir=tmp))

    def put(p, t):
        os.makedirs(os.path.dirname(d + p), exist_ok=True)
        with open(d + p, "w") as f:
            f.write(t)
    put("/etc/nginx/conf.d/a.conf", "server { listen 80; location / { proxy_pass http://127.0.0.1:9101; } }\n")
    put("/proc/1/cmdline", "init")
    put("/etc/systemd/system/multi-user.target.wants/x", "")
    put("/srv/web/package.json", "{}")
    c = {"Id": "web", "Config": {"User": "1000", "Labels": {"com.docker.compose.project.working_dir": d + "/srv/web"} if compose else {}},
         "Mounts": [], "NetworkSettings": {"Ports": {"8000/tcp": [{"HostIp": "127.0.0.1", "HostPort": "9101"}]}}}
    put("/apps.json", json.dumps([c]))
    put("/docker.py", DOCKER % (d + "/apps.json"))
    put("/finds.txt", "FIND\tcode\tHIGH\t%s/srv/web/server.js:2\trequest input reaches exec\tw\tf\n"
                      "FIND\tsecrets\tMEDIUM\t%s/srv/web/.env\tenvironment file with secrets is readable by every account\tw\tf\n" % (d, d))
    e = dict(os.environ, VORWATCH_SYS_ROOT=d, VORWATCH_DOCKER="%s %s/docker.py" % (sys.executable, d))
    r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "bin", "vorwatch-attackpath"), d + "/finds.txt"], env=e,
                       capture_output=True, text=True, timeout=60)
    return [l for l in r.stdout.splitlines() if l.startswith("FIND\tchain")]


report("G19: a compose folder joins the chain", len(chains(True)) == 1)
report("G19: without the compose label nothing is reachable", chains(False) == [])

# --- scoreboard: rows that rest on saved live runs
board = load("parity/scoreboard.py", "vw_board")
records = os.path.join(tmp, "root", "parity", "records")
os.makedirs(records)
real_root = board.ROOT
board.ROOT = os.path.join(tmp, "root")
try:
    board.key_record(None)
    report("22: no record drops the row", False, "no Narrow")
except board.Narrow:
    report("22: no record drops the row", True)
shutil.copy(os.path.join(real_root, "parity", "records", "key-check-2026-12-27.json"), records)
try:
    report("22: the saved record and Groq's address keep the row", "still matches" in board.key_record(None))
except board.Narrow as e:
    report("22: the saved record and Groq's address keep the row", False, e)
board.LIVE_KEY = ("Groq", "https://api.groq.com/openai/v1/other")
try:
    board.key_record(None)
    report("22: another address than the live run drops the row", False, "no Narrow")
except board.Narrow:
    report("22: another address than the live run drops the row", True)
board.ROOT = real_root
with open(os.path.join(ROOT, "parity", "scoreboard.py"), encoding="utf-8") as f:
    text = f.read()
report("16: a run against this machine is not counted", '"this machine"), "the newest saved run was against a model on this machine' in text)
mc_file = "model-check-2026-12-27.json"
with open(os.path.join(ROOT, "parity", "records", mc_file), encoding="utf-8") as f:
    good = json.load(f)
loader = board.importlib.machinery.SourceFileLoader


class Patched(loader):
    """model_check with its records folder moved, so a changed record can be tried"""
    def exec_module(self, module):
        super().exec_module(module)
        module.RECORDS = records


def model_row(record):
    for n in os.listdir(records):
        if n.startswith("model-check-"):
            os.remove(os.path.join(records, n))
    if record:
        with open(os.path.join(records, mc_file), "w", encoding="utf-8") as f:
            json.dump(record, f)
    board.importlib.machinery.SourceFileLoader = Patched
    try:
        return "still matches" in board.model_steps(None)
    except board.Narrow:
        return False
    finally:
        board.importlib.machinery.SourceFileLoader = loader


report("16: the saved run against a hosted model keeps the row", model_row(good))
report("16: no record drops the row", not model_row(None))
for host in ("this machine", "", "127.0.0.1", "192.168.1.5", "box", "stub.local", "gpu.lan"):
    report("16: a run against %r drops the row" % host, not model_row(dict(good, host=host)))
report("16: a record under another date drops the row", not model_row(dict(good, time="2026-12-20T00:00:00Z")))
report("26: the listening check needs no ss", "ss -ltnH" not in board.DASHBOARD and "/proc/net/tcp" in board.DASHBOARD)
report("26: the box keeps the caller's proxy", "shlex.quote(os.environ[k])" in text)
report("22 has a live check", [r for r in board.ROWS if r[0] == "22"][0][5] is board.key_record)

# --- docs
with open(os.path.join(ROOT, "docs", "COMMANDS.md"), encoding="utf-8") as f:
    report("COMMANDS says where verify sums reads names from", "read from the folder of SHA256SUMS" in f.read())

shutil.rmtree(tmp, True)
print("%d failed" % failed)
sys.exit(1 if failed else 0)
