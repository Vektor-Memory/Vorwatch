#!/usr/bin/env python3
"""outside retest of 156b1e6: YAML 1.1 booleans, CPAN findings without OSV.dev, a long max-age, deep nesting. No network."""
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader("r2_" + name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


conf, k8s, web, flow = (load("vorwatch-" + n) for n in ("confscan", "k8s", "webprobe", "flowcore"))
failed = []


def check(name, ok, got=""):
    if not ok:
        failed.append(name)
        print("FAIL %s: %r" % (name, got))


POD = ("apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  hostNetwork: %(on)s\n  containers:\n  - name: a\n"
       "    image: x:1\n    securityContext:\n      privileged: %(on)s\n      allowPrivilegeEscalation: %(on)s\n")
for word in ("true", "yes", "on", "y", "YES"):
    text = POD % {"on": word}
    keys = {k for k, _ in conf.kubernetes(text)}
    check("confscan " + word, {"k-host", "k-priv", "k-root"} <= keys, keys)
    keys = {k for k, _ in conf.kubernetes_lines(text)}
    check("confscan lines " + word, {"k-host", "k-priv", "k-root"} <= keys, keys)
    keys = set(k8s.pod_keys(k8s.yaml_docs(text)[0]))
    check("k8s " + word, {"host", "priv", "rootset"} <= keys, keys)
for word in ("false", "no", "off"):
    keys = {k for k, _ in conf.kubernetes(POD % {"on": word})}
    check("confscan quiet " + word, not keys & {"k-host", "k-priv", "k-root"}, keys)

check("long max-age", isinstance(list(web.judge([("Strict-Transport-Security", "max-age=" + "9" * 5000)], True)), list))
deep = 'val a = "' + '${"' * 3000
check("deep nesting", len(flow.mask(deep, "kotlin")) == len(deep))

with tempfile.TemporaryDirectory() as top:
    cpan = os.path.join(top, "cpan.json")
    with open(cpan, "w") as f:
        json.dump({"dists": {"Made-Up": {"advisories": [{"id": "CPANSA-Made-Up-1", "affected_versions": ["<2.0"]}]}}}, f)
    osv = os.path.join(top, "osv")
    os.mkdir(osv)

    def scan(*purls, **env):
        sbom = os.path.join(top, "b.json")
        with open(sbom, "w") as f:
            json.dump({"bomFormat": "CycloneDX", "components": [{"name": "x", "purl": p} for p in purls]}, f)
        keep = {"PATH": os.environ.get("PATH", ""), "HOME": top, "USERPROFILE": top, "SystemRoot": os.environ.get("SystemRoot", ""),
                "VORWATCH_OFFLINE": "true", "VORWATCH_CPANSA_FILE": cpan, "VORWATCH_LIB_CACHE": os.path.join(top, "c.json")}
        keep.update(env)
        return subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-libscan"), "--sbom", sbom],
                              env=keep, capture_output=True, text=True, timeout=60).stdout

    perl, node = "pkg:cpan/AUTHOR/Made-Up@1.0", "pkg:npm/leftpadx@1.0.0"
    out = scan(perl)
    check("CPAN alone, offline", "CPANSA-Made-Up-1" in out and "OK\tcomplete" in out and "ERR" not in out, out)
    for name, env in (("unsynced database", {"VORWATCH_OSV_DB": osv}), ("offline", {})):
        out = scan(perl, node, **env)
        check("CPAN kept, " + name, "CPANSA-Made-Up-1" in out and "ERR\t" in out and "OK\tcomplete" not in out, out)

print("%d failure(s)" % len(failed))
sys.exit(1 if failed else 0)
