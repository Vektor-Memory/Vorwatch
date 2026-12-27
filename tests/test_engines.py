"""python tests/test_engines.py  - other scanners, with made-up outputs; no real scanner is run or downloaded."""
import builtins
import contextlib
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "..", "bin")
FAILED = []

FAKE = r'''
import json, os, sys
tool, a = sys.argv[1], sys.argv[2:]
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(json.dumps({"tool": tool, "args": a, "cwd": os.getcwd(), "offline": os.environ.get("TRIVY_OFFLINE_SCAN")}) + "\n")
def after(flag):
    return a[a.index(flag) + 1]
if a[-1] in ("--version", "-version", "version"):
    print(tool + " 9.8.7")
elif tool == "hadolint":
    print(json.dumps([{"file": p, "line": 1, "code": c, "level": "warning", "message": m}
                      for p in a if p.endswith("Dockerfile") for c, m in (("DL3002", "last user is root"), ("DL9999", "something else"))]))
elif tool == "checkov":
    print(json.dumps({"results": {"failed_checks": [
        {"check_id": "CKV_AWS_24", "check_name": "ssh open", "file_abs_path": p, "file_line_range": [1, 7], "severity": None}
        for p in a if p.endswith(".tf")]}}))
elif tool == "trivy" and a[0] == "config":
    t = a[-1]
    name = os.path.basename(t) if os.path.isfile(t) else "main.tf"
    json.dump({"Results": [{"Target": name, "Misconfigurations": [{"ID": "DS-0002" if name == "Dockerfile" else "AVD-AWS-0107",
               "Title": "t", "Severity": "HIGH", "Status": "FAIL", "CauseMetadata": {"StartLine": 2, "EndLine": 6}}]}]}, open(after("--output"), "w"))
elif tool == "trivy":
    json.dump({"Results": [{"Target": "app.js", "Secrets": [{"RuleID": "trivy-secret", "StartLine": 3, "Match": "HIDDENVALUE"}]}]},
              open(after("--output"), "w"))
elif tool == "gosec":
    out = [x for x in a if x.startswith("-out=")][0][5:]
    json.dump({"Golang errors": {}, "Issues": [{"severity": "HIGH", "confidence": "HIGH", "rule_id": "G201",
               "file": os.path.join(os.getcwd(), "main.go"), "line": "3-4"}]}, open(out, "w"))
elif tool == "gitleaks":
    json.dump([{"File": os.path.join(after("--source"), "app.js"), "StartLine": 3, "RuleID": "leak-rule", "Secret": "HIDDENVALUE"}],
              open(after("--report-path"), "w"))
else:
    json.dump({"results": [{"path": os.path.join(a[-1], "app.js"), "check_id": ".".join(p for p in os.path.splitdrive(os.path.dirname(after("--config")))[1].replace("\\", "/").split("/") if p) + ".my-rule", "start": {"line": 5},
                            "extra": {"severity": "WARNING"}}]}, open(after("--output"), "w"))
'''


def check(name, ok, show=""):
    print(("ok   " if ok else "FAIL ") + name)
    if not ok:
        FAILED.append(name)
        print(show[-2000:])


def put(root, rel, text):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    return path


with tempfile.TemporaryDirectory() as tmp:
    fake = put(tmp, "fake.py", FAKE).replace("\\", "/")
    log = os.path.join(tmp, "calls.jsonl")
    python = sys.executable.replace("\\", "/")
    base = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
    base.update(FAKE_LOG=log, VORWATCH_CLOUD_CONF=os.path.join(tmp, "cloud.conf"), VORWATCH_CLOUD_LEDGER=os.path.join(tmp, "out.jsonl"),
                VORWATCH_CONFIG=os.path.join(tmp, "none.conf"), VORWATCH_DIR=tmp, VORWATCH_SYS_ROOT=os.path.join(tmp, "sys"))
    for tool in ("trivy", "hadolint", "checkov", "gitleaks", "semgrep", "opengrep", "gosec", "go"):
        base["VORWATCH_" + tool.upper()] = "%s %s %s" % (python, fake, tool)

    def run(helper, *args, **extra):
        r = subprocess.run([sys.executable, os.path.join(BIN, helper)] + list(args), env=dict(base, **extra),
                           capture_output=True, text=True, timeout=200)
        return r.stdout + r.stderr

    def calls():
        with open(log, encoding="utf-8") as f:
            return [json.loads(l) for l in f]

    rows = json.loads(run("vorwatch-engines", "--json"))
    check("engines are listed with version, licence and install page",
          len(rows) == 7 and all(r["installed"] and r["version"] == "9.8.7" and r["licence"] and r["install"].startswith("https://") for r in rows), str(rows))

    project = os.path.join(tmp, "project")
    put(project, "Dockerfile", "FROM node:20\nCMD x\n")
    put(project, "main.tf", 'resource "aws_security_group" "a" {\n ingress {\n  from_port = 22\n  to_port = 22\n  cidr_blocks = ["0.0.0.0/0"]\n }\n}\n')
    open(log, "w").close()
    out = run("vorwatch-confscan", VORWATCH_PAR_ROOTS=project)
    finds = [l.split("\t") for l in out.splitlines() if l.startswith("FIND")]
    root = [f for f in finds if f[4] == "the image runs as root"]
    check("root: one finding, ours, naming both engines",
          len(root) == 1 and "also reported by hadolint (DL3002), trivy (DS-0002)" in root[0][5], out)
    check("open port: one finding, naming both engines",
          sum("also reported by checkov (CKV_AWS_24), trivy (AVD-AWS-0107)" in l for l in out.splitlines()) == 1
          and not any("ssh open" in f[4] for f in finds), out)
    check("an unmatched engine result is separate and labelled", any(f[4] == "something else (reported by hadolint (DL9999))" for f in finds), out)
    check("engines named in the summary", "also ran hadolint and checkov and trivy" in out, out)
    seen = calls()
    check("run offline, outside the scanned folder, no downloads",
          all(c["offline"] == "true" and not c["cwd"].startswith(project) for c in seen)
          and all("--skip-download" in c["args"] for c in seen if c["tool"] == "checkov"), str(seen))
    check("switch turns them off", "reported by" not in run("vorwatch-confscan", VORWATCH_PAR_ROOTS=project, VORWATCH_APP_EXTERNAL="false"))

    put(project, "main.tf", 'module "x" {\n  source = "terraform-aws-modules/vpc/aws"\n}\n')
    open(log, "w").close()
    out = run("vorwatch-confscan", VORWATCH_PAR_ROOTS=project)
    check("remote modules: trivy held back and it is said",
          "remote modules" in out and not any(c["tool"] == "trivy" and os.path.isdir(c["args"][-1]) for c in calls()), out)
    run("vorwatch-cloud", "on", "engine-modules")
    open(log, "w").close()
    run("vorwatch-confscan", VORWATCH_PAR_ROOTS=project)
    with open(os.path.join(tmp, "out.jsonl"), encoding="utf-8") as f:
        check("allowed: it runs and is recorded",
              "engine-modules" in f.read() and any(c["tool"] == "trivy" and os.path.isdir(c["args"][-1]) for c in calls()))

    app = os.path.join(tmp, "apps", "one")
    put(app, "package.json", "{}")
    put(app, "app.js", "const a = 1;\nconst b = 2;\nconst c = 3;\n")
    rules = put(tmp, "rules.yml", "rules: []\n")
    env = dict(VORWATCH_APP_DIRS=os.path.dirname(app), VORWATCH_WEB_ROOTS="none", VORWATCH_ADMIN_URLS="none",
               VORWATCH_SEMGREP_CONFIG=rules)
    open(log, "w").close()
    out = run("vorwatch-appscan", **env)
    check("one secret reported by two engines is one finding",
          sum("reported by gitleaks (leak-rule), trivy (trivy-secret)" in l for l in out.splitlines()) == 1 and "HIDDENVALUE" not in out, out)
    check("opengrep is preferred and uses your rules", "reported by opengrep (my-rule)" in out and not any(c["tool"] == "semgrep" for c in calls()), out)
    loader = importlib.machinery.SourceFileLoader("vwk", os.path.join(BIN, "vorwatch-k8s"))
    k8s = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwk", loader))
    loader.exec_module(k8s)
    doc = k8s.yaml_docs('a: {b: {c: [d, {e: "f,g}"}]}, h: 1}\ni: [{name: s, hostPath: {path: /x}}]\n')[0]
    check("k8s files: nested flow YAML is read",
          doc == {"a": {"b": {"c": ["d", {"e": "f,g}"}]}, "h": 1}, "i": [{"name": "s", "hostPath": {"path": "/x"}}]}, str(doc))
    put(app, "go.mod", "module x\n")
    put(app, "main.go", "package main\n\nfunc main() {\n}\n")
    open(log, "w").close()
    out = run("vorwatch-appscan", **env)
    check("gosec stays off until asked", not any(c["tool"] == "gosec" for c in calls()), out)
    open(log, "w").close()
    out = run("vorwatch-appscan", **dict(env, VORWATCH_GOSEC_ON="true"))
    check("gosec runs when asked", "reported by gosec (G201)" in out, out)
    open(log, "w").close()
    out = run("vorwatch-appscan", **dict(env, VORWATCH_SEMGREP_CONFIG="p/ci"))
    check("registry rule names are refused", "is not a file or folder" in out and not any(c["tool"] == "opengrep" for c in calls()), out)

# 'engines install', with made-up downloads: no network and no real program
def load_engines():
    loader = importlib.machinery.SourceFileLoader("vwe", os.path.join(BIN, "vorwatch-engines"))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwe", loader))
    loader.exec_module(mod)
    return mod


def quiet(call):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = call()
    return code, out.getvalue()


e = load_engines()
check("every pinned download is https, sized and has a full SHA-256",
      all(p[4].startswith("https://") and p[2] > 10 ** 6 and re.fullmatch("[0-9a-f]{64}", p[3])
          for p in (e.pin(n, a) for n in e.INSTALLABLE + ("vorwatch-ui",) for a in ("amd64", "arm64"))))
with tempfile.TemporaryDirectory() as tmp:
    root = os.path.join(tmp, "engines")
    os.environ.update(VORWATCH_ENGINES_DIR=root, VORWATCH_CLOUD_CONF=os.path.join(tmp, "cloud.conf"),
                      VORWATCH_CLOUD_LEDGER=os.path.join(tmp, "out.jsonl"), VORWATCH_CONFIG=os.path.join(tmp, "none.conf"))
    os.environ.pop("VORWATCH_OFFLINE", None)
    program = b"#!/bin/sh\necho fake 1.2.3\n"
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w:gz") as tar:
        for name, body in (("gitleaks", program), ("../outside", b"no")):
            info = tarfile.TarInfo(name)
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))
    blobs = {"gitleaks.tar.gz": packed.getvalue(), "hadolint": program, "trivy.tar.gz": b"changed on the way"}
    asked = []

    def fake_pin(name, arch):
        file = name + ("" if name == "hadolint" else ".tar.gz")
        good = blobs[file] if name != "trivy" else b"what was pinned"
        return "1.2.3", file, len(good), hashlib.sha256(good).hexdigest(), "https://example.invalid/" + file

    def fake_fetch(url, path, size):
        asked.append(url)
        with open(path, "wb") as f:
            f.write(blobs[url.rsplit("/", 1)[1]])

    e.pin, e.fetch, e.machine = fake_pin, fake_fetch, lambda: "amd64"
    builtins.input = lambda _: "n"
    code, out = quiet(lambda: e.main(["install", "hadolint", "gitleaks"]))
    check("lists size, licence and source, then 'no' downloads nothing",
          code == 1 and "MB" in out and "GPL-3.0" in out and "example.invalid" in out and not asked and not os.path.exists(root), out)
    code, out = quiet(lambda: e.main(["install", "hadolint", "gitleaks", "--yes"]))
    check("--yes installs a plain file and one file from an archive",
          code == 0 and all(open(os.path.join(root, "bin", n), "rb").read() == program for n in ("hadolint", "gitleaks"))
          and not os.path.exists(os.path.join(tmp, "outside")) and os.listdir(root) == ["bin"], out)
    with open(os.path.join(tmp, "out.jsonl"), encoding="utf-8") as f:
        check("downloads are recorded", f.read().count("engine-install") == 2)
    code, out = quiet(lambda: e.main(["install", "trivy", "--yes"]))
    check("a wrong checksum installs nothing", code == 1 and "does not match" in out
          and not os.path.exists(os.path.join(root, "bin", "trivy")), out)
    if os.name == "posix":
        os.environ.pop("VORWATCH_HADOLINT", None)
        path, os.environ["PATH"] = os.environ["PATH"], tmp
        check("an installed engine is picked up", e.command("hadolint") == [os.path.join(root, "bin", "hadolint")])
        os.chmod(os.path.join(root, "bin"), 0o777)
        check("not from a folder others can change", e.command("hadolint") is None)
        os.environ["PATH"] = path
    ui = os.path.join(tmp, "ui")
    os.mkdir(ui)
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w:gz") as tar:
        for name, body in (("vorwatch-ui", program), ("THIRD-PARTY-NOTICES.txt", b"notices"), ("../outside", b"no")):
            info = tarfile.TarInfo(name)
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))
    good = blobs["vorwatch-ui.tar.gz"] = packed.getvalue()
    real, e.pin = e.pin, lambda n, a: ("1", n + ".tar.gz", len(good), hashlib.sha256(good).hexdigest(), "https://example.invalid/%s.tar.gz" % n)
    blobs["vorwatch-ui.tar.gz"] = good[:-1] + b"x"
    code, out = quiet(lambda: e.main(["dashboard", ui]))
    check("dashboard: a changed download leaves nothing", code == 1 and "does not match" in out and os.listdir(ui) == [], out)
    blobs["vorwatch-ui.tar.gz"] = good
    code, out = quiet(lambda: e.main(["dashboard", ui]))
    check("dashboard: the program and its notices only", code == 0 and sorted(os.listdir(ui)) == ["THIRD-PARTY-NOTICES.txt", "vorwatch-ui"]
          and not os.path.exists(os.path.join(tmp, "outside")), out)

    def no_answer(url, path, size):
        raise OSError("no route")
    e.fetch = no_answer
    code, out = quiet(lambda: e.main(["dashboard", ui]))
    check("dashboard: no answer has its own exit code", code == 3 and "could not be downloaded" in out, out)
    e.pin, e.fetch = real, fake_fetch
    del asked[:]
    os.environ["VORWATCH_OFFLINE"] = "true"
    code, out = quiet(lambda: e.main(["dashboard", ui]))
    check("dashboard: offline mode blocks it", code == 2 and "offline" in out and not asked, out)
    code, out = quiet(lambda: e.main(["install", "hadolint", "--yes"]))
    check("offline mode blocks it", code == 2 and "offline" in out and not asked, out)
    os.environ.pop("VORWATCH_OFFLINE")
    code, out = quiet(lambda: e.main(["install", "semgrep", "--yes"]))
    check("only the six listed engines can be installed", code == 2 and not asked, out)

print("%d failed" % len(FAILED))
sys.exit(1 if FAILED else 0)
