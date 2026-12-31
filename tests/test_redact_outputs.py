"""Made-up secrets come out of no written or sent output. Nothing is sent: every sender is replaced by a recorder."""
import contextlib
import glob
import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
S = ["Zq7Fake" + "Val9xKp2", "Mw3Fake" + "Sub8rTq5", "hunter" + "fake"]
TEXTS = ["enable password %s" % S[0], "password['db'] = '%s'" % S[1], "requirepass %s" % S[2]]


def load(n):
    l = importlib.machinery.SourceFileLoader("o_" + n.replace("-", "_"), os.path.join(BIN, n))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(l.name, l))
    l.exec_module(m)
    return m


def run(out, name, args, env, text=None):
    p = subprocess.run(args, input=text, capture_output=True, encoding="utf-8", errors="replace", env=env, timeout=120)
    out[name] = p.stdout
    if not p.stdout:
        out[name + " (stderr)"] = p.stderr


def main():
    out, sent = {}, []
    with tempfile.TemporaryDirectory() as d:
        def put(name, text):
            with open(os.path.join(d, name), "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
            return os.path.join(d, name)

        finds = "".join("FIND\tweb\tHIGH\t/a:%d\t%s\t%s\t%s\n" % (i + 1, t, t, t) for i, t in enumerate(TEXTS))
        scan = put("f.txt", finds)
        put("extra-findings.txt", "".join("g\tHIGH\tweb\t/a:1\t%s\t%s\t%s\n" % (t, t, t) for t in TEXTS))
        put("app-findings.txt", "".join("HIGH APP-WATCH: /a:1: %s\n" % t for t in TEXTS))
        alerts = put("alerts.log", "".join("[2026-01-01 00:00:00] ALERT: %s\n" % t for t in TEXTS))
        env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
        env.update(VORWATCH_DIR=d, VORWATCH_CLOUD_CONF=os.path.join(d, "cloud.conf"), VORWATCH_OFFLINE="true")
        py = [sys.executable, "-I"]
        tool = lambda n, *a: py + [os.path.join(BIN, n)] + list(a)

        run(out, "sarif", tool("vorwatch-sarif", scan), env)
        run(out, "triage", tool("vorwatch-triage", scan), env)
        run(out, "triage json", tool("vorwatch-triage", scan, "--json"), env)
        ident = json.loads(out["triage json"])["findings"][0]["id"]
        report = os.path.join(d, "false-alarm.json")
        run(out, "false alarm", tool("vorwatch-triage", "false-alarm", ident, "--reason", TEXTS[0], "--report", report, scan), env)
        for kind in ("json", "junit"):
            run(out, "export " + kind, tool("vorwatch-export", kind, scan, alerts), env)
        run(out, "export asff", tool("vorwatch-export", "asff", scan, "--account-id", "123456789012", "--region", "eu-west-1"), env)
        run(out, "fleet export", tool("vorwatch-fleetview", "export", os.path.join(d, "s.json"), "--name", "s"), env)
        run(out, "bundle", tool("vorwatch-bundle", d, "--no-sbom", "--out", os.path.join(d, "b")), env)
        # the report, its JSON and the web page are shell: they need a POSIX system
        if os.name == "posix" and shutil.which("bash"):
            vw = os.path.join(BIN, "vorwatch")
            run(out, "report", ["bash", vw, "report"], env)
            run(out, "report json", ["bash", vw, "report", "--json"], env)
            run(out, "html", ["bash", os.path.join(BIN, "vorwatch-web"), "html", os.path.join(d, "r.html")], env)
        for path in [report, os.path.join(d, "s.json"), os.path.join(d, "r.html")] + glob.glob(os.path.join(d, "b", "*")):
            if os.path.isfile(path):
                with open(path, encoding="utf-8", errors="replace") as f:
                    out[os.path.basename(path)] = f.read()

        # notify text: the real message is built, then recorded in place of being sent
        def record(service, url, note, headers=None, body=None, **k):
            sent.append((service, body.decode("utf-8", "replace") if isinstance(body, bytes) else json.dumps(body)))
            return b"{}" if k.get("raw") else {}

        hook = "http://127.0.0.1:9/x"
        os.environ.update(VORWATCH_DIR=d, VORWATCH_CLOUD_CONF=env["VORWATCH_CLOUD_CONF"], VORWATCH_NOTIFY_LEVEL="all",
                          VORWATCH_ALERT_WEBHOOK_URL=hook, VORWATCH_TEAMS_WEBHOOK_URL=hook, VORWATCH_SLACK_WEBHOOK_URL=hook,
                          VORWATCH_DISCORD_WEBHOOK_URL=hook, VORWATCH_GCHAT_WEBHOOK_URL=hook,
                          VORWATCH_SIGNED_WEBHOOK_URL=hook, VORWATCH_SIGNED_WEBHOOK_SECRET="x" * 32)
        for name in ("vorwatch-notify", "vorwatch-notify-chat", "vorwatch-notify-more"):
            m = load(name)
            m.vwc.allowed = lambda *a, **k: (True, "")
            m.vwc.deliver = m.vwc.call = record
            before, stdin = len(sent), sys.stdin
            sys.stdin = io.TextIOWrapper(io.BytesIO("".join("CRITICAL: %s\n" % t for t in TEXTS).encode()))
            try:
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    m.main([])
            finally:
                sys.stdin = stdin
            out[name] = "\n".join(b for _, b in sent[before:])
    bad = ["%s holds no output" % k for k, v in out.items() if not v]
    bad += ["%s leaks secret %d" % (k, i) for k, v in out.items() for i, s in enumerate(S) if s in v]
    for b in bad:
        print("FAIL", b, out.get(b.split(" holds")[0] + " (stderr)", "")[-300:])
    print("%d output(s), %d message(s) recorded, %d failure(s): %s" % (len(out), len(sent), len(bad), ", ".join(out)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
