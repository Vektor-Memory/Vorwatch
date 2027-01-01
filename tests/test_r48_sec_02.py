#!/usr/bin/env python3
"""A scanned repository's config cannot get a command run by a fetch, even where git ignores GIT_NO_LAZY_FETCH."""
import importlib.machinery
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "..", "bin")
sys.dont_write_bytecode = True
sys.path.insert(0, BIN)
if not shutil.which("git"):
    print("SKIP: no git")
    sys.exit(0)


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


seen, real = [], subprocess.run


def spy(cmd, *args, **kw):
    seen.append(kw.get("env"))
    return real(cmd, *args, **kw)


with tempfile.TemporaryDirectory() as t:
    repo, marker = os.path.join(t, "repo"), os.path.join(t, "ran").replace("\\", "/")
    real(["git", "init", "-q", repo], check=True)
    for key, value in (("core.sshCommand", "echo x > '%s' #" % marker), ("protocol.ssh.allow", "always")):
        real(["git", "-C", repo, "config", key, value], check=True)
    ci, deep = load("vorwatch-ci"), load("vorwatch-deepsecrets")
    ci.subprocess.run = spy
    ci.git(repo, "rev-parse", "HEAD")
    ci_env, seen[:] = seen[-1], []
    run = type("Run", (), {"stopped": True, "end": 0, "note": lambda *a: None, "over": lambda *a: True})()
    try:
        deep.history(repo, run)
    except Exception:
        pass
    ci.subprocess.run = real
    assert seen, "the history scan did not call git"
    for env in (ci_env, seen[0]):
        old = {k: v for k, v in env.items() if k != "GIT_NO_LAZY_FETCH" and not k.startswith("GIT_CONFIG_")}
        real(["git", "-C", repo, "ls-remote", "ssh://host.invalid/x"], env=old, capture_output=True, timeout=30)
        assert not os.path.exists(marker), "the repository's own command ran"
print("PASS")
