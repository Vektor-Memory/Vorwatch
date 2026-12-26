"""The newer helpers, run through the main vorwatch command. Linux only. Planted values are built from pieces."""
import json
import os
import shutil
import subprocess
import sys
import tempfile

if os.name != "posix":
    print("skip: the main command is tested on Linux")
    sys.exit(0)
MAIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch")
failed = []


def report(name, ok, out=""):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)
        print(out[-2000:])


tmp = tempfile.mkdtemp(prefix="vwwire-")
site, sysroot = os.path.join(tmp, "site"), os.path.join(tmp, "sys")
os.makedirs(site)
os.makedirs(sysroot)
value = "k9Tq" + "2mZp" + "7Lw4" + "Xc8r"
for name, text in ((".env", "SERVICE_TOKEN=%s\n" % value), ("b.env", "PAYMENTS=sk_" + "test_" + value * 2 + "\n"), ("a.txt", "npm_" + "a1B2" * 9 + "\n"),
                   ("Dockerfile", "FROM node:20\n")):
    with open(os.path.join(site, name), "w") as f:
        f.write(text)
env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
env.update(VORWATCH_DIR=os.path.join(tmp, "state"), VORWATCH_CONFIG=os.path.join(tmp, "none"), VORWATCH_PAR_ROOTS=site,
           VORWATCH_SYS_ROOT=sysroot, VORWATCH_CLOUD_CONF=os.path.join(tmp, "cloud.conf"), VORWATCH_HETZNER_TOKEN="x" * 20)


def run(*args):
    p = subprocess.run(["bash", MAIN] + list(args), capture_output=True, text=True, env=env, timeout=600)
    return p.returncode, p.stdout + p.stderr


rc, out = run("posture")
report("second secret pass reported", "a.txt:1" in out, out)
report("artifact check reported", "Dockerfile:1" in out, out)
report("a confident guess is listed, a test payment key is held in the extra tier",
       "site/.env:1" in out and "b.env:1" not in out and "in the extra tier" in out, out)
report("value never printed", value not in out, out)
with open(os.path.join(tmp, "state", "extra-findings.txt")) as f:
    rows = f.read().splitlines()
report("held line kept with its note", any("b.env:1" in r and "extra tier" in r for r in rows), "\n".join(rows))
report("account checks stay off", not any("Hetzner" in r for r in rows), "\n".join(rows))
rc, out = run("report", "--json")
posture = json.loads(out).get("posture", {}) if rc == 0 else {}
report("report --json counts posture results", posture.get("checked") is True and posture.get("extra_tier", 0) >= 1
       and posture.get("low", 0) + posture.get("medium", 0) >= 1, out)
rc, out = run("cloud", "api", "hetzner")
report("cloud api says it is off", rc == 2 and "not run" in out, out)
sarif = os.path.join(tmp, "v.sarif")
with open(sarif, "w") as f:
    json.dump({"runs": [{"results": []}]}, f)
rc, out = run("pr-comment", sarif)
report("pr-comment prints text", rc == 0 and "Vorwatch: 0 finding(s)" in out, out)
rc, out = run("image", os.path.join(tmp, "missing.tar"))
report("image uses the OCI-aware reader", rc != 0 and "helper" not in out, out)
rc, out = run("pr-comment", "--help")
report("help lists pr-comment", rc == 0 and "pr-comment" in out, out)
rc, out = run("ai-scan", site)
report("ai-scan only previews without --send", rc == 0 and "Nothing was sent" in out, out)
rc, out = run("ai-scan", site, "--send")
report("ai-scan is off by default", rc == 2 and "ai-code is off" in out, out)
rc, out = run("keycheck", "--dry-run")
report("keycheck is reachable from vorwatch", "unknown command" not in out and "not installed" not in out and rc != 127, out)
bundle = os.path.join(tmp, "bundle")
rc, out = run("evidence", "bundle", "--out", bundle, "--no-sbom")
report("evidence bundle is reachable", os.path.isfile(os.path.join(bundle, "action-plan.csv")), out)
rc, out = run("attest", os.path.join(site, "a.txt"), "--out", os.path.join(tmp, "a.json"))
report("attest is reachable and says unsigned", rc == 0 and "NOT signed" in out, out)
rc, out = run("slim")
report("slim on an empty system is not checked", rc == 2 and "NOT CHECKED" in out, out)
shutil.rmtree(tmp)
sys.exit(1 if failed else 0)
