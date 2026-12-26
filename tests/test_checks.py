"""Add-on checks: validation, matching, the switches and the examples. No root or network needed."""
import glob
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "..", "bin", "vorwatch-checks")
failed = []


def report(name, ok, out=""):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)
        print(out[-1500:])


with tempfile.TemporaryDirectory(prefix="vwchk-") as tmp:
    env = dict(os.environ, VORWATCH_CHECKS_DIR=os.path.join(tmp, "d"), VORWATCH_DIR=os.path.join(tmp, "s"),
               VORWATCH_SYS_ROOT=os.path.join(tmp, "root"))
    os.makedirs(os.path.join(tmp, "root", "etc"))
    with open(os.path.join(tmp, "root", "etc", "x.conf"), "w") as f:
        f.write("a\nsecretvalue yes\n")

    def run(*args):
        p = subprocess.run([sys.executable, BIN] + list(args), capture_output=True, text=True, env=env, timeout=60)
        return p.returncode, p.stdout + p.stderr

    def write(name, **change):
        c = {"id": "x-one", "title": "t", "type": "file_line", "severity": "low", "fix": "f", "paths": ["/etc/x.conf"],
             "match": "yes$", "test": {"bad": ["yes"], "good": ["no"]}}
        c.update(change)
        path = os.path.join(tmp, name + ".json")
        with open(path, "w") as f:
            json.dump(c, f)
        return path

    examples = glob.glob(os.path.join(os.path.dirname(os.path.dirname(BIN)), "checks-examples", "*.json"))
    report("there are examples", len(examples) >= 6)
    for path in examples:
        rc, out = run("test", path)
        report("example passes its own test: " + os.path.basename(path), rc == 0, out)
    for name, change in (("unknown key", {"command": "id"}), ("unknown type", {"type": "script"}),
                         ("parent path", {"paths": ["/etc/../x"]}), ("proc path", {"paths": ["/proc/1/environ"]}),
                         ("nested repeat", {"match": "(a+)+$"}), ("bad id", {"id": "../x"}),
                         ("control characters", {"title": "a\nb"}), ("failing own test", {"test": {"bad": ["no"], "good": ["yes"]}})):
        rc, out = run("add", write("bad", **change))
        report("refused: " + name, rc == 2, out)
    rc, out = run("add", write("x-one"))
    report("add", rc == 0, out)
    rc, out = run("run")
    report("finds the line by number", rc == 1 and "/etc/x.conf:2" in out, out)
    report("never prints the line", "secretvalue" not in out, out)
    rc, out = run("disable", "x-one")
    report("disable", rc == 0 and run("run") == (0, ""), out)
    rc, out = run("enable", "x-one")
    report("enable", rc == 0 and run("run")[0] == 1, out)
    rc, out = run("list", "--json")
    report("list", rc == 0 and json.loads(out)["checks"][0]["enabled"] is True, out)
sys.exit(1 if failed else 0)
