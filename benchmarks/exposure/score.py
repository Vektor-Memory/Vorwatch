#!/usr/bin/env python3
"""Exposure ranking benchmark:  python score.py tune|check|final [--json]

Builds each described server as a folder tree, asks Vorwatch's ranking (vorwatch-context) where each finding
folder stands, and compares the order with the ground truth. Nothing is requested over the network.
"""
import hashlib
import importlib.machinery
import importlib.util
import itertools
import json
import os
import subprocess
import sys
import tempfile
import types

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
CONTEXT = os.path.join(HERE, "..", "..", "bin", "vorwatch-context")
NEED = {"exposed": 2, "local": 1, "dormant": 0}
GIVEN = {"HIGH": 2, "MEDIUM": 1, "LOW": 0}
FROZEN = os.path.join(HERE, "final.sha256")


def load_context():
    loader = importlib.machinery.SourceFileLoader("vwc", CONTEXT)
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwc", loader))
    loader.exec_module(module)
    return module


def digest(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read().replace(b"\r\n", b"\n")).hexdigest()


def put(root, path, text):
    full = root + path
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def build(s, root):
    """write the server into root; returns the docker inspect answer"""
    for it in s["items"]:
        put(root, it["folder"] + "/package.json", "{}")
    for p in s.get("procs", []):
        base = "/proc/%d" % p["pid"]
        cwd = root + p["cwd"]
        os.makedirs(cwd, exist_ok=True)
        argv = [a.replace("{root}", root) for a in p["argv"]]
        for a in argv[1:]:
            if a.startswith(root):
                put(root, a[len(root):], "")
        put(root, base + "/cmdline", "\0".join(argv) + "\0")
        put(root, base + "/cwd", cwd)
        rows = []
        for n, (addr, port) in enumerate(p.get("listen", [])):
            inode = "%d%02d" % (p["pid"], n)
            put(root, "%s/fd/%d" % (base, 3 + n), "socket:[%s]" % inode)
            hexaddr = "0100007F" if addr == "127.0.0.1" else "00000000"
            rows.append("0: %s:%04X 00000000:0000 0A 0 0 0 0 0 %s\n" % (hexaddr, port, inode))
        table = root + "/proc/net/tcp"
        os.makedirs(os.path.dirname(table), exist_ok=True)
        if not os.path.exists(table):
            put(root, "/proc/net/tcp", "header\n")
        with open(table, "a", newline="\n") as f:
            f.write("".join(rows))
    if not s.get("procs"):
        put(root, "/proc/1/cmdline", "/sbin/init\0")
        put(root, "/proc/1/cwd", root + "/")
    if s.get("nginx"):
        put(root, "/etc/nginx/sites-enabled/site", s["nginx"])
    if s.get("apache"):
        put(root, "/etc/apache2/sites-enabled/site.conf", s["apache"])
    for name, u in s.get("units", {}).items():
        folder = u["text"].split("WorkingDirectory=")[1].split("\n")[0]
        put(root, "/etc/systemd/system/" + name, u["text"].replace("{w}", folder))
        if u["enabled"]:
            put(root, "/etc/systemd/system/multi-user.target.wants/" + name, "")
    if s.get("cron"):
        put(root, "/etc/crontab", "\n".join(s["cron"]) + "\n")
    if s.get("pm2"):
        put(root, "/root/.pm2/dump.pm2", json.dumps([{"pm2_env": {"status": a["status"], "pm_cwd": a["cwd"]}} for a in s["pm2"]]))
    if s.get("ufw"):
        put(root, "/etc/ufw/status.txt", s["ufw"])
    for path, text in s.get("files", {}).items():
        put(root, path, text)
    return [{"NetworkSettings": {"Ports": {"80/tcp": [{"HostIp": c["ip"], "HostPort": str(c["port"])}]}},
             "Mounts": [{"Type": "bind", "Source": root + c["source"]}] if c.get("source") else [],
             "Config": {"Labels": {"com.docker.compose.project.working_dir": root + c["project"]} if c.get("project") else {}}}
            for c in s.get("docker", [])]


def rank_scenario(context, s):
    """{folder: (severity Vorwatch gives a HIGH finding there, exposure word)}"""
    with tempfile.TemporaryDirectory() as tmp:
        root = os.path.realpath(tmp).replace("\\", "/")
        docker = build(s, root)

        def run(cmd, **kw):
            out = "c1\n" if "ps" in cmd else json.dumps(docker)
            return types.SimpleNamespace(stdout=out, returncode=0)
        context.subprocess = types.SimpleNamespace(run=run, SubprocessError=subprocess.SubprocessError,
                                                   TimeoutExpired=subprocess.TimeoutExpired)
        old = os.environ.get("VORWATCH_DOCKER")
        os.environ["VORWATCH_DOCKER"] = "fake-docker" if docker else ""
        try:
            live = context.Live(root)
        finally:
            if old is None:
                os.environ.pop("VORWATCH_DOCKER")
            else:
                os.environ["VORWATCH_DOCKER"] = old
        out = {}
        for it in s["items"]:
            exposure = live.level(root + it["folder"])[0]
            out[it["folder"]] = (context.rank("HIGH", exposure), exposure)
        return out


def score(scenarios, ranked):
    """pairs: of two findings with different need, the more exposed one ranked strictly higher (a tie is half)"""
    pairs = right = items = exact = 0
    under, over = [], []
    for s in scenarios:
        got = ranked[s["id"]]
        for it in s["items"]:
            sev, word = got[it["folder"]]
            items += 1
            diff = GIVEN[sev] - NEED[it["truth"]]
            exact += diff == 0
            if diff:
                (under if diff < 0 else over).append("%s %s: truth %s, ranked %s (%s)" % (s["id"], it["folder"], it["truth"], sev, word))
        for a, b in itertools.combinations(s["items"], 2):
            if NEED[a["truth"]] != NEED[b["truth"]]:
                hi, lo = (a, b) if NEED[a["truth"]] > NEED[b["truth"]] else (b, a)
                d = GIVEN[got[hi["folder"]][0]] - GIVEN[got[lo["folder"]][0]]
                pairs += 1
                right += 1 if d > 0 else 0.5 if d == 0 else 0
    return {"scenarios": len(scenarios), "findings": items, "pairs": pairs,
            "pair_accuracy": round(right / pairs, 3) if pairs else None, "severity_only_pair_accuracy": 0.5,
            "exact_level": "%d/%d" % (exact, items), "ranked_too_low": under, "ranked_too_high": over}


def load_split(split):
    path = os.path.join(HERE, split + ".json")
    if split == "final":
        with open(FROZEN) as f:
            if f.read().split()[0] != digest(path):
                raise SystemExit("final.json no longer matches final.sha256: the final split was changed")
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def main(argv):
    if not argv or argv[0] not in ("tune", "check", "final"):
        sys.stderr.write(__doc__)
        return 2
    scenarios, context = load_split(argv[0]), load_context()
    result = score(scenarios, {s["id"]: rank_scenario(context, s) for s in scenarios})
    result = dict(split=argv[0], ranking_code_sha256=digest(CONTEXT)[:16], platform=sys.platform, **result)
    if "--json" in argv:
        print(json.dumps(result, indent=1))
    else:
        for k, v in result.items():
            print("%s: %s" % (k, v if not isinstance(v, list) else "".join("\n  " + x for x in v) or "none"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
