"""round 13: a pull_request_target workflow that checks out the head in flow-style YAML must fail the HIGH gate"""
import os, subprocess, sys, tempfile, json
B = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
HEAD = "${{ github.event.pull_request.head.sha }}"
CASES = {
    "flow map": "on: pull_request_target\njobs: {a: {runs-on: x, steps: [{uses: actions/checkout@v4, with: {ref: '%s'}}]}}\n" % HEAD,
    "flow quoted key": 'on: pull_request_target\njobs: {"a": {"runs-on": "x", "steps": [{"uses": "actions/checkout@v4", "with": {"ref": "%s"}}]}}\n' % HEAD,
    "block": "on: pull_request_target\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: %s\n" % HEAD,
}
SAFE = "on: pull_request_target\njobs: {a: {runs-on: x, steps: [{uses: actions/checkout@v4, with: {ref: main}}]}}\n"
def run(text):
    root, out = tempfile.mkdtemp(), tempfile.mkdtemp()
    os.makedirs(root + "/.github/workflows")
    open(root + "/.github/workflows/a.yml", "w").write(text)
    p = subprocess.run([sys.executable, "-I", B + "/vorwatch-ci", root, "--out", out, "--fail-on", "HIGH"], capture_output=True, text=True)
    f = json.load(open(out + "/vorwatch-triage.json"))["findings"]
    return p.returncode, [e for e in f if e["sev"] == "HIGH" and e["tier"] == "default"]
bad = 0
for name, text in CASES.items():
    rc, hi = run(text)
    if rc != 1 or not hi:
        print("FAIL", name, rc, len(hi)); bad = 1
rc, hi = run(SAFE)
if hi:
    print("FAIL safe twin flagged HIGH"); bad = 1
print("ok" if not bad else "failed"); sys.exit(bad)
