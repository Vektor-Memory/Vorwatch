#!/usr/bin/env python3
"""planted made-up secrets must not come out of any redactor or written output"""
import importlib.machinery, importlib.util, json, os, subprocess, sys, tempfile

B = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
sys.dont_write_bytecode = True


def load(n):
    l = importlib.machinery.SourceFileLoader(n.replace("-", "_"), os.path.join(B, n))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(l.name, l))
    l.exec_module(m)
    return m


V = "Zq8vLm2p" + "Tr9xWc4K"
CASES = ["REDISCLI_AUTH=" + V, "APP_KEY=" + V, "JWT_SIGNING_KEY=" + V, "STRIPE_KEY=" + V, "AccountKey=" + V, "passphrase=" + V,
         "pw=" + V, '{\\"password\\": \\"%s\\"}' % V, "<password>%s</password>" % V, "'apiKey' => '%s'" % V, "password is " + V,
         "password=Aa1;" + V, "password=Aa1'" + V, "--client-secret " + V, "mysql -u root -p%s db" % V, "sshpass -p %s ssh h" % V,
         "curl -u admin:%s http://x" % V, "redis-cli -a " + V, "docker login -u a -p " + V, "Authorization: token " + V,
         "Cookie: session=" + V, "https://%s@github.com/a" % V, "postgres://u:Aa@%s@db/x" % V, "postgres://u:Aa/%s@db/x" % V,
         "GET /x?key=" + V, "glrt-" + V, "whsec_" + V, "sk_test_" + V, "gsk_" + V, "ya29." + V + V,
         "https://ptb.discord.com/api/webhooks/1/" + V, "https://x.webhook.office.com/webhookb2/" + V,
         "-----BEGIN RSA PRIVATE KEY-----\n%s\n-----END RSA PRIVATE KEY-----" % V, "root:$6$saltsalt$%s:19000" % (V * 3)]
KEEP = ["APP-WATCH: secrets: /srv/app/config.js:3", "secrets: file", "TOKEN-WATCH: checked", "http://h:8080/a@b", "PasswordAuthentication yes",
        "self-test pass: ok", "docker run -u 1000:1000 x"]


def main():
    bad = []
    vwc, vwg, mcp = load("vorwatch-cloud"), load("vorwatch-gcommon"), load("vorwatch-mcp")
    tr = load("vorwatch-tracee")
    mcp.review = load("vorwatch-review") if not hasattr(mcp, "review") else mcp.review
    for name, f in (("scrub", vwc.redact_secrets), ("reports", vwg.redact), ("chat", vwc.redact), ("mcp", mcp.redact),
                    ("tracee", lambda t: tr.scrub(t, 4000))):
        bad += ["%s: %r" % (name, c) for c in CASES if V[:8] in f(c)]
    bad += ["changed: %r -> %r" % (k, vwc.redact_secrets(k)) for k in KEEP if vwc.redact_secrets(k) != k]
    doc = json.dumps({"a": "password=" + V, "b": 1})
    json.loads(vwc.redact_secrets(doc))   # JSON stays JSON
    with tempfile.TemporaryDirectory() as d:
        row = "FIND\tc\tHIGH\t/a:1\tpassword=%s\ttoken=%s\tapiKey=%s\n" % (V, V, V)
        for n, t in (("f.txt", row), ("extra-findings.txt", "g\tHIGH\tc\t/a:1\tpassword=%s\tw\tf\n" % V),
                     ("app-findings.txt", "HIGH APP-WATCH: /a:1: password=%s\n" % V),
                     ("alerts.log", "[2026-01-01 00:00:00] ALERT: password=%s\n" % V)):
            with open(os.path.join(d, n), "w", encoding="utf-8") as f:
                f.write(t)
        env = dict(os.environ, VORWATCH_DIR=d)
        run = lambda *a: subprocess.run([sys.executable, "-I"] + list(a), capture_output=True, text=True, env=env).stdout
        outs = {"sarif": run(os.path.join(B, "vorwatch-sarif"), os.path.join(d, "f.txt"))}
        run(os.path.join(B, "vorwatch-fleetview"), "export", os.path.join(d, "s.json"), "--name", "s")
        run(os.path.join(B, "vorwatch-bundle"), d, "--no-sbom", "--out", os.path.join(d, "b"))
        for n in ("s.json", "b/action-plan.csv", "b/handling-log.csv"):
            with open(os.path.join(d, n), encoding="utf-8") as f:
                outs[n] = f.read()
        bad += ["%s leaks" % k for k, v in outs.items() if V in v or not v]
    for b in bad:
        print("FAIL", b)
    print("%d failure(s)" % len(bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
