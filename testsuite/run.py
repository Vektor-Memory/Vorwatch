#!/usr/bin/env python3
"""Run a server-check tool in two throwaway containers per distribution (planted and clean) and score it.

  run.py --tool DIR --setup CMD --baseline CMD --scan CMD [--distro NAME ...] [--out DIR]

DIR is copied to /opt/tool in each container. CMDs are shell commands run as root inside it; the output of
--scan is what gets scored. A tool that keeps no baseline can pass --baseline true. Needs Docker; the
containers reach the network only to install the listed distribution packages."""
import argparse
import json
import os
import subprocess
import sys

import score

HERE = os.path.dirname(os.path.abspath(__file__))
DISTROS = {
    "ubuntu": ("ubuntu:24.04", "export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && apt-get install -y -qq --no-install-recommends python3 openssh-server iproute2 >/dev/null"),
    "debian": ("debian:12", "export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && apt-get install -y -qq --no-install-recommends python3 openssh-server iproute2 >/dev/null"),
    "alpine": ("alpine:3.22", "apk add -q bash python3 openssh-server"),
    "rocky": ("rockylinux:9-minimal", "microdnf install -y -q python3 openssh-server iproute findutils diffutils procps-ng >/dev/null"),
}


def docker(*args, stdin=None, timeout=900):
    return subprocess.run(["docker"] + list(args), input=stdin, capture_output=True, timeout=timeout)


def sh(name, script, check=True):
    p = docker("exec", "-i", name, "sh", "-s", stdin=script.encode())
    out = (p.stdout + p.stderr).decode("utf-8", "replace")
    if check and p.returncode:
        raise RuntimeError("%s: exit %d\n%s\n%s" % (name, p.returncode, script[:300], out[-1500:]))
    return out


def one(distro, role, a):
    image, packages = DISTROS[distro]
    name = "vw-suite-%s-%s" % (distro, role)
    p = docker("run", "-d", "--rm", "--name", name, image, "sleep", "3600")
    if p.returncode:
        raise RuntimeError(p.stderr.decode())
    try:
        sh(name, packages)
        docker("cp", os.path.abspath(a.tool), name + ":/opt/tool")
        sh(name, "ssh-keygen -A >/dev/null 2>&1; mkdir -p /run/sshd /var/www/html /etc/cron.d /etc/sudoers.d /etc/profile.d\n" + a.setup)
        cases = score.cases(distro)
        for c in cases:
            if c[role]["before"]:
                sh(name, c[role]["before"])
        sh(name, a.baseline)
        for c in cases:
            if c[role]["after"]:
                sh(name, c[role]["after"])
        return sh(name, a.scan, check=False)
    finally:
        docker("stop", "-t", "1", name)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--tool", required=True)
    p.add_argument("--setup", default="true")
    p.add_argument("--baseline", default="true")
    p.add_argument("--scan", required=True)
    p.add_argument("--distro", action="append", choices=sorted(DISTROS))
    p.add_argument("--out", default=os.path.join(HERE, "results"))
    a = p.parse_args()
    os.makedirs(a.out, exist_ok=True)
    failed = 0
    for d in a.distro or list(DISTROS):
        try:
            texts = {}
            for role in ("planted", "clean"):
                texts[role] = one(d, role, a)
                with open(os.path.join(a.out, "%s-%s.txt" % (d, role)), "w", encoding="utf-8", newline="\n") as f:
                    f.write(texts[role])
        except (RuntimeError, subprocess.TimeoutExpired) as e:
            print("%s: NOT RUN: %s" % (d, e))
            failed = 1
            continue
        result = score.score(d, texts["planted"].splitlines(), texts["clean"].splitlines())
        with open(os.path.join(a.out, d + ".json"), "w", newline="\n") as f:
            json.dump(result, f, indent=1)
        score.show(result)
    return failed


if __name__ == "__main__":
    sys.exit(main())
