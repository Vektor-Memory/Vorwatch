#!/usr/bin/env python3
"""made-up secrets with no name beside them: 40 random characters and a .pgpass line; hashes and ids stay"""
import base64, hashlib, importlib.machinery, importlib.util, os, sys

B = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
sys.dont_write_bytecode = True


def load(n):
    l = importlib.machinery.SourceFileLoader(n.replace("-", "_"), os.path.join(B, n))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(l.name, l))
    l.exec_module(m)
    return m


AWS = "wJalrXUtnFEMI/K7MDENG+" + "bPxRfiCYfakeKEY012"
TOKEN = "q7RfLm2x9TzKp4Wn" + "8Vb3Hc6Jd1Ys5Ga0Ue2Mt4Qs"
PW = "q7Rf-Lm2x" + "9Tz"
ESC = "q7Rf\\:Lm2x" + "9Tz"
HIDE = [(AWS, AWS), ("got %s here" % TOKEN, TOKEN), ('{"m": "a\\n%s"}' % AWS, AWS),
        ("db.internal:5432:app:svc:" + PW, PW), ("*:*:*:postgres:" + PW, PW), ("10.0.0.5:5432:*:app_user:" + ESC + "\n", ESC),
        ("line 'localhost:5432:app:svc:%s' was read" % PW, PW)]
D = b"made up"
KEEP = [hashlib.sha1(D).hexdigest(), hashlib.sha1(D).hexdigest().upper(), hashlib.sha256(D).hexdigest(),
        "123e4567-e89b-12d3-a456-426614174000", "sha1-" + base64.b64encode(hashlib.sha1(D).digest()).decode(),
        "sha512-" + base64.b64encode(hashlib.sha512(D).digest()).decode(), "h1:" + base64.b64encode(hashlib.sha256(D).digest()).decode(),
        "SHA256:" + base64.b64encode(hashlib.sha256(D).digest()).decode().rstrip("="),
        "fontInfoOpenTypeOS2CodePageRangesOptions", "A1" * 32 + "\n" + TOKEN, "src/app.py:12:34:undefined name",
        "12:30:45:123:started", "org.example:library:jar:1.2.3", "web.internal:8080:api:v2:/health check"]


def main():
    vwc, vwg, mcp, tr = load("vorwatch-cloud"), load("vorwatch-gcommon"), load("vorwatch-mcp"), load("vorwatch-tracee")
    bad = []
    for name, f in (("scrub", vwc.redact_secrets), ("reports", vwg.redact), ("chat", vwc.redact), ("mcp", mcp.redact),
                    ("tracee", lambda t: tr.scrub(t, 4000))):
        bad += ["%s: case %d passed through" % (name, i) for i, (text, value) in enumerate(HIDE) if value in f(text)]
    bad += ["changed: %r -> %r" % (k, vwc.redact_more(k)) for k in KEEP if vwc.redact_more(k) != k]
    for b in bad:
        print("FAIL", b)
    print("%d failure(s)" % len(bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
