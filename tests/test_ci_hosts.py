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
                           env={k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")})
        report(name + ": stops without settings", r.returncode == 2 and b"Set VORWATCH_VERSION" in r.stderr, r.stderr)
try:
    import yaml
    for name in FILES:
        if name.endswith(".yml"):
            with open(os.path.join(ROOT, "templates", "ci", name), encoding="utf-8") as f:
                report(name + ": parses as YAML", isinstance(yaml.safe_load(f), dict))
except ImportError:
    print("     YAML not parsed: PyYAML is not installed")
sys.exit(1 if failed else 0)
