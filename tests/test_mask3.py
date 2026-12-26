#!/usr/bin/env python3
"""planted made-up secrets: escaped quotes in a quoted value, and an AWS secret next to its key ID"""
import importlib.machinery, importlib.util, json, os, subprocess, sys

B = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
sys.dont_write_bytecode = True


def load(n):
    l = importlib.machinery.SourceFileLoader(n.replace("-", "_"), os.path.join(B, n))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(l.name, l))
    l.exec_module(m)
    return m


H, T = "Zq8vLm" + "2pTr", "9xWc4K" + "nB7d"
ID = "AKIA" + "FAKEFAKEFAKE1234"
AWS = "wJalrXUtnFEMI/K7MDENG+" + "bPxRfiCYfakeKEY012"
assert len(AWS) == 40
CASES = ['password="%s\\"%s"' % (H, T), "password='%s\\'%s'" % (H, T), "password='%s''%s'" % (H, T),
         "password='%s'\\''%s'" % (H, T), json.dumps({"password": H + '"' + T}), json.dumps({"m": 'password="%s\\"%s"' % (H, T)}),
         json.dumps({"m": 'token="%s %s"' % (H, T)}), "%s,%s" % (ID, AWS), "%s:%s" % (ID, AWS), "%s %s" % (ID, AWS),
         "Access key ID,Secret access key\n%s,%s" % (ID, AWS), "key %s\n  %s\n" % (ID, AWS)]
KEEP = ["%s in /srv/app/config/Production2/settingsXy.py" % ID, "%s commit 3f786850e387550fdab836ed7e6dc881de23001b" % ID,
        "see /opt/Vorwatch2/reports/Daily/summaryAbc.txt"]


def main():
    vwc, vwg, mcp = load("vorwatch-cloud"), load("vorwatch-gcommon"), load("vorwatch-mcp")
    tr = load("vorwatch-tracee")
    bad = []
    for name, f in (("scrub", vwc.redact_secrets), ("reports", vwg.redact), ("chat", vwc.redact), ("mcp", mcp.redact),
                    ("tracee", lambda t: tr.scrub(t, 4000))):
        for c in CASES:
            out = f(c)
            if any(p in out for p in (H, T, AWS[:12], AWS[-12:])):
                bad.append("%s: %r -> %r" % (name, c, out))
    bad += ["changed: %r -> %r" % (k, vwc.redact_secrets(k)) for k in KEEP[1:] if vwc.redact_secrets(k).replace("[redacted]", ID) != k]
    for d in (json.dumps({"password": H + '"' + T, "b": 1}), json.dumps({"m": "password=" + H, "b": 1})):
        try:
            json.loads(vwc.redact_secrets(d))
        except ValueError:
            bad.append("JSON broken: " + vwc.redact_secrets(d))
    out = subprocess.run([sys.executable, "-I", os.path.join(B, "vorwatch-cloud"), "scrub"], input="\n".join(CASES),
                         capture_output=True, text=True).stdout
    if not out or any(p in out for p in (H, T, AWS[:12])):
        bad.append("scrub command leaks")
    for b in bad:
        print("FAIL", b)
    print("%d failure(s)" % len(bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
