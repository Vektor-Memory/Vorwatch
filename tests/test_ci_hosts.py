"""The CI files for other hosts: pinned image, settings checked, script is valid shell. They have not run on those hosts."""
import os
import re
import shutil
import subprocess
import sys
import textwrap

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
FILES = ("bitbucket-pipelines.yml", "azure-pipelines.yml", "Jenkinsfile", "circleci-config.yml")
failed = []


def report(name, ok, detail=""):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)
        print(detail)


def block(text, name):
    """the shell script inside the file"""
    if name == "Jenkinsfile":
        body = text.split("sh '''#!/bin/bash\n")[1].split("'''")[0].replace("\\\\", "\\")
    else:
        lines = text.split("\n")
        start = next(i for i, l in enumerate(lines) if l.strip().endswith("set -eu"))
        pad = len(lines[start]) - len(lines[start].lstrip())
        end = start
        while end < len(lines) and (not lines[end].strip() or lines[end].startswith(" " * pad)):
            end += 1
        body = "\n".join(lines[start:end]) + "\n"
    return textwrap.dedent(body)


bash = shutil.which("bash")
if os.name == "nt":   # Git's bash, not the WSL launcher
    bash = next((p for p in (os.path.join(os.environ.get("ProgramFiles", ""), "Git", "bin", "bash.exe"), bash)
                 if p and os.path.isfile(p) and "system32" not in p.lower()), None)
for name in FILES:
    with open(os.path.join(ROOT, "templates", "ci", name), encoding="utf-8") as f:
        text = f.read()
    images = re.findall(r"python:[\w.]+(?:@sha256:[0-9a-f]+)?", text)
    report(name + ": image pinned by digest", bool(images) and all(re.search(r"@sha256:[0-9a-f]{64}$", i) for i in images), images)
    report(name + ": says it is untried", "UNTRIED" in text)
    script = block(text, name)
    report(name + ": checksum checked before unpacking", 0 < script.find("sha256sum -c") < script.find("tar -xzf"))
    if bash and os.path.exists(bash):
        r = subprocess.run([bash, "-n"], input=script.encode(), capture_output=True)
        report(name + ": shell syntax", r.returncode == 0, r.stderr)
        r = subprocess.run([bash, "-c", script], capture_output=True, timeout=60,
                           env={k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
                           | {"VORWATCH_COMMIT": ""})
        report(name + ": stops without settings", r.returncode == 2 and b"Set VORWATCH_VERSION" in r.stderr, r.stderr)
# the GitHub and GitLab files, and both ways of installing, against a local repository that stands in for GitHub
import hashlib
import json
import tempfile

tmp = tempfile.mkdtemp(prefix="vwci-")
src = os.path.join(tmp, "src")
os.makedirs(os.path.join(src, "bin"))
with open(os.path.join(src, "package.json"), "w") as f:
    json.dump({"version": "0.17.0"}, f)
genv = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
            GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
for args in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "x"]):
    subprocess.run(["git", "-C", src] + args, check=True, env=genv, capture_output=True)
sha = subprocess.run(["git", "-C", src, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
for name in FILES + ("github-actions.yml", "gitlab-ci.yml"):
    if not (bash and os.path.exists(bash)):
        break
    with open(os.path.join(ROOT, "templates", "ci", name), encoding="utf-8") as f:
        lines = f.read().split("\n")
    text = "\n".join(lines)
    if name == "Jenkinsfile":
        inside = block(text, name).split("\n")
        script = "\n".join(inside[:next(i for i, l in enumerate(inside) if "package/package.json" in l) + 1]) + "\n"
    else:
        a = next(i for i, l in enumerate(lines) if l.strip().startswith(("need()", "VORWATCH_VERSION=")))
        b = next(i for i, l in enumerate(lines) if "package/package.json" in l)
        script = "set -eu\n" + textwrap.dedent("\n".join(lines[a:b + 1])) + "\n"
    env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
    env.update(VORWATCH_VERSION="0.17.0", VORWATCH_COMMIT=sha, VORWATCH_REPO="https://example.invalid/v.git",
               RUNNER_TEMP=tmp.replace("\\", "/"), TMPDIR=tmp.replace("\\", "/"), GIT_CONFIG_COUNT="1",
               GIT_CONFIG_KEY_0="url.%s.insteadOf" % src.replace("\\", "/"),
               GIT_CONFIG_VALUE_0="https://example.invalid/v.git")
    if "python3 -I -c" in script and not shutil.which("python3"):
        continue

    def go(**more):
        return subprocess.run([bash, "-c", script], capture_output=True, timeout=60, env=dict(env, **more), cwd=tmp)

    r = go()
    report(name + ": installs the pinned commit", r.returncode == 0, r.stderr)
    report(name + ": refuses a short hash", go(VORWATCH_COMMIT=sha[:12]).returncode == 2)
    report(name + ": refuses another version", go(VORWATCH_VERSION="9.9.9").returncode != 0)
    report(name + ": URL without checksum stops", go(VORWATCH_URL="https://example.invalid/x.tgz").returncode == 2)

# GitLab leaves its job token in .git/config: the template takes it out before the scan reads the folder
with open(os.path.join(ROOT, "templates", "ci", "gitlab-ci.yml"), encoding="utf-8") as f:
    line = next(l.strip() for l in f if "git remote set-url" in l)
if bash and os.path.exists(bash):
    job = os.path.join(tmp, "job")
    made = "made" + "up-job-value"   # not a real token
    for args in (["init", "-q", job], ["-C", job, "remote", "add", "origin",
                                       "https://gitlab-ci-token:%s@gitlab.example/g/p.git" % made]):
        subprocess.run(["git"] + args, check=True, capture_output=True)
    r = subprocess.run([bash, "-c", "set -eu\n" + line], capture_output=True, timeout=60, cwd=job,
                       env=dict(os.environ, CI_PROJECT_URL="https://gitlab.example/g/p"))
    with open(os.path.join(job, ".git", "config"), encoding="utf-8") as f:
        config = f.read()
    report("gitlab-ci.yml: job token leaves .git/config",
           r.returncode == 0 and made not in config and "https://gitlab.example/g/p.git" in config, r.stderr)

try:
    import yaml
    for name in FILES:
        if name.endswith(".yml"):
            with open(os.path.join(ROOT, "templates", "ci", name), encoding="utf-8") as f:
                report(name + ": parses as YAML", isinstance(yaml.safe_load(f), dict))
except ImportError:
    print("     YAML not parsed: PyYAML is not installed")
sys.exit(1 if failed else 0)
