#!/usr/bin/env python3
"""the bounded YAML reader and the Kubernetes, Helm and workflow checks that use it"""
import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")
failed = 0


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def check(name, ok, detail=""):
    global failed
    failed += not ok
    print("%s %s %s" % ("ok  " if ok else "FAIL", name, "" if ok else str(detail)[:300]))


k8s, conf, ci = load("vorwatch-k8s"), load("vorwatch-confscan"), load("vorwatch-cicheck")
y = k8s.yaml_docs


def refused(name, text, **kw):
    start = time.time()
    try:
        y(text, **kw)
        check(name, False, "was read")
    except ValueError:
        check(name, time.time() - start < 5, "slow")


for name, text, want in (
    ("nested block", "a:\n  - b: 1\n    c: [x, 'y,z']\n  -\n    - 2\n", [{"a": [{"b": 1, "c": ["x", "y,z"]}, [2]]}]),
    ("list at the key's indent", "a:\n- 1\nb: true\n", [{"a": [1], "b": True}]),
    ("multi-line flow", "a: {b: [1,\n  2],  # note\n  c: \"x # y\"}\n", [{"a": {"b": [1, 2], "c": "x # y"}}]),
    ("multi-line quoted", "a: 'one\n  two'\n", [{"a": "one two"}]),
    ("multi-line plain", "a: one\n  two\nb: 1\n", [{"a": "one two", "b": 1}]),
    ("literal and folded", "a: |\n  x\n  # kept\nb: >-\n  y\n  z\n", [{"a": "x\n# kept\n", "b": "y z"}]),
    ("anchor, alias, merge", "d: &d {a: 1, b: 2}\ne:\n  <<: *d\n  b: 3\nf: *d\n",
     [{"d": {"a": 1, "b": 2}, "e": {"a": 1, "b": 3}, "f": {"a": 1, "b": 2}}]),
    ("documents and tags", "%YAML 1.2\n--- # one\na: !Ref x\n---\n- &z !t 1\n- *z\n...\n", [{"a": "x"}, [1, 1]]),
    ("windows line ends", "a:\r\n  b: c\r\n", [{"a": {"b": "c"}}]),
):
    try:
        check(name, y(text) == want, y(text))
    except ValueError as e:
        check(name, False, e)

bomb = "a: &a [x,x,x,x,x,x,x,x,x,x]\n" + "".join(
    "%s: &%s [%s]\n" % (c, c, ",".join("*" + p for _ in range(10))) for p, c in zip("abcdefgh", "bcdefghi"))
refused("anchor bomb", bomb)
refused("merge bomb", "a: &a {k: 1}\n" + "".join("m%d: &a {<<: [*a, *a], k%d: *a}\n" % (i, i) for i in range(60)))
refused("big string repeated", "a: &a " + "x" * 200000 + "\nb: [" + "*a," * 2000 + "]\n")
refused("self reference", "a: &a [*a]\n")
refused("deep flow", "a: " + "[" * 100000 + "]" * 100000 + "\n")
refused("deep block", "".join(" " * i + "a:\n" for i in range(3000)))
refused("deep dashes", "- " * 5000 + "x\n")
refused("too large", "a: 1\n" * 2000000)
for name, text in (("template value", "a: {{ .Values.x }}\n"), ("template line", "a: 1\n{{- if .x }}\nb: 2\n{{- end }}\n"),
                   ("template in flow", "a: {n: {{ .n }}}\n"), ("tab indent", "a:\n\tb: 1\n"), ("open quote", "a: \"x\n"),
                   ("open bracket", "a: [1\n"), ("unknown alias", "a: *no\n"), ("bad indent", "a:\n    b: 1\n  c: 2\n")):
    refused(name, text)
refused("strict repeated key", "a: 1\na: 2\n", strict=True)
start = time.time()
for text in ("a: " + " " * 200000 + "x", "a: '" + "''" * 100000, 'a: "' + "\\" * 100001, "a: " + "&x " * 30000,
             "a: [" + "!t " * 30000, "k" * 300000 + "\n", "a:\n" + "  b\n" * 100000):
    try:
        y(text)
    except ValueError:
        pass
check("long lines stay fast", time.time() - start < 20, time.time() - start)


def keys(text):
    del conf.UNREAD[:]
    return sorted(set(conf.kubernetes(text)))


POD = "apiVersion: v1\nkind: Pod\nspec:\n"
check("tree: lines", keys(POD + "  hostPID: true\n  containers:\n  - securityContext:\n      privileged: true\n") ==
      [("k-host", 4), ("k-priv", 7)], keys(POD + "  hostPID: true\n"))
check("tree: value before name", keys("env:\n- value: hunter2hunter2\n  name: DB_PASSWORD\n") == [("k-secret", 3)])
check("tree: multi-line flow", keys(POD + "  securityContext: {\n    runAsUser:\n      0}\n") == [("k-root", 5)])
check("tree: capabilities list", [k for k, _ in keys("capabilities:\n  add:\n  - NET_ADMIN\n  - SYS_ADMIN\n")] == ["k-priv"])
check("tree: dropped ALL is fine", not keys("capabilities:\n  drop:\n  - ALL\n"))
check("manifest inside a text block", keys("data:\n  pod.yaml: |\n    spec:\n      hostNetwork: true\n") == [("k-host", 4)])
check("unreadable: line search, and said", keys("a: {{ .x }}\nprivileged: true\n") == [("k-priv", 2)] and bool(conf.UNREAD))
check("readable: not marked", not keys("a: 1\n") and not conf.UNREAD)

chart = tempfile.mkdtemp()
os.mkdir(os.path.join(chart, "templates"))
FILES = {"Chart.yaml": "apiVersion: v2\nname: c\n", "values.yaml": "sc:\n  privileged: true\nnet: true\n",
         "templates/ok.yaml": POD + "  hostNetwork: {{ .Values.net }}\n  containers:\n  - name: {{ .Release.Name }}\n"
                              "    securityContext:\n      {{- toYaml .Values.sc | nindent 6 }}\n",
         "templates/branch.yaml": POD + "  {{- if .Capabilities.x }}\n  hostPID: true\n  {{- else }}\n  hostPID: false\n  {{- end }}\n",
         "templates/inc.yaml": POD.replace("spec:\n", "metadata:\n  labels:\n    {{- include \"c.labels\" . | nindent 4 }}\n") +
                               "spec:\n  hostIPC: true\n"}
for name, text in FILES.items():
    with open(os.path.join(chart, name), "w") as f:
        f.write(text)


def helm(name):
    del conf.UNREAD[:]
    return sorted(set(conf.helm(FILES["templates/" + name], os.path.join(chart, "templates", name))))


got = helm("ok.yaml")
check("helm: values applied", [k for k, _ in got] == ["k-host", "k-priv"] and got[0][1] == 4, got)
got = helm("branch.yaml")
check("helm: both branches, and said", got == [("k-host", 5)] and bool(conf.UNREAD), got)
got = helm("inc.yaml")
check("helm: include left out, and said", [k for k, _ in got] == ["k-host"] and bool(conf.UNREAD), got)
out = subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-confscan")], env=dict(os.environ, VORWATCH_PAR_ROOTS=chart),
                     capture_output=True, text=True).stdout
check("helm: the scan says what it could not read", "branch.yaml was not fully checked" in out, out)


def flow(text):
    unread = []
    return sorted(ci.workflow(text, unread)), bool(unread)


got = flow("on: push\npermissions: {}\njobs:\n  a:\n    runs-on:\n    - self-hosted\n    steps:\n    - {uses: a/b@v1}\n"
           "    - run: >\n        curl x\n        | sh\n")
check("workflow: flow step and folded run", got == ([("pin-3p", 8), ("pipe", 9)], False), got)
got = flow("permissions: {}\nx: |\n  uses: a/b@v1\n")
check("workflow: text is not a step", got == ([], False), got)
got = flow("s: &s\n- run: echo ${{ github.event.issue.title }}\njobs: {a: {steps: *s}}\npermissions: write-all\n")
check("workflow: alias once", got == ([("inject", 2), ("writeall", 1)], False), got)
got = flow("jobs:\n\tbad\n  - uses: a/b@v1\n")
check("workflow: unreadable is searched and said", got == ([("noperm", 1), ("pin-3p", 3)], True), got)
print("\n%d failed" % failed)
sys.exit(1 if failed else 0)
