"""python tests/test_k8sdepth.py - Pod Security Standards and CIS-style Kubernetes checks. No cluster, no network."""
import importlib.machinery
import importlib.util
import os
import sys

sys.dont_write_bytecode = True
path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-k8s")
loader = importlib.machinery.SourceFileLoader("k8sdepth", path)
k8s = importlib.util.module_from_spec(importlib.util.spec_from_loader("k8sdepth", loader))
loader.exec_module(k8s)
failed = 0


def keys(text):
    return set(k8s.object_keys(k8s.yaml_docs(text)[0]))


def check(name, ok, got=""):
    global failed
    failed += not ok
    print(("pass  " if ok else "FAIL  ") + name + ("" if ok else " %s" % (got,)))


def case(key, bad, good):
    b, g = keys(bad), keys(good)
    check("flags " + key, key in b, b)
    check("quiet " + key, key not in g, g)


POD = "kind: Pod\nspec:\n"
CON = POD + "  containers:\n  - name: a\n    image: x:1\n"
case("noescalate", CON, CON + "    securityContext: {allowPrivilegeEscalation: false}\n")
case("noseccomp", CON, POD + "  securityContext: {seccompProfile: {type: RuntimeDefault}}\n  containers:\n  - image: x:1\n")
case("noseccomp", CON, POD + "  os: {name: windows}\n  containers:\n  - image: x:1\n")
case("voltype", CON + "  volumes:\n  - name: v\n    nfs: {server: s, path: /p}\n", CON + "  volumes:\n  - name: v\n    emptyDir: {}\n")
case("probehost", CON + "    livenessProbe:\n      httpGet: {host: 10.0.0.1, port: 80}\n", CON + "    livenessProbe:\n      httpGet: {port: 80}\n")
case("probehost", CON + "    lifecycle:\n      preStop:\n        tcpSocket: {host: a, port: 1}\n", CON)
case("secretenv", CON + "    envFrom:\n    - secretRef: {name: s}\n", CON + "    envFrom:\n    - configMapRef: {name: s}\n")
case("priv", POD + "  ephemeralContainers:\n  - image: x:1\n    securityContext: {privileged: true}\n", CON)
check("no memory limit asked of a temporary container", "limits" not in keys(POD + "  ephemeralContainers:\n  - image: x:1\n"))

ROLE = "kind: ClusterRole\nmetadata: {name: r}\nrules:\n- apiGroups: ['']\n"
case("podrole", ROLE + "  resources: [pods]\n  verbs: [create]\n", ROLE + "  resources: [pods]\n  verbs: [get]\n")
case("wildpart", ROLE + "  resources: [services]\n  verbs: ['*']\n", ROLE + "  resources: [services]\n  verbs: [get]\n")

BIND = "kind: ClusterRoleBinding\nmetadata: {name: b}\nroleRef: {name: view}\nsubjects:\n"
case("masters", BIND + "- {kind: Group, name: system:masters}\n", BIND + "- {kind: Group, name: team}\n")
case("defsabind", BIND + "- {kind: ServiceAccount, name: default, namespace: a}\n", BIND + "- {kind: ServiceAccount, name: web, namespace: a}\n")
case("allauth", BIND + "- {kind: Group, name: system:serviceaccounts}\n", BIND + "- {kind: Group, name: team}\n")

NS = "kind: Namespace\nmetadata:\n  name: a\n"
case("nopsa", NS, NS + "  labels:\n    pod-security.kubernetes.io/enforce: restricted\n")
case("nopsa", NS + "  labels:\n    pod-security.kubernetes.io/enforce: privileged\n", "kind: Namespace\nmetadata: {name: kube-system}\n")

# a Helm template must not end the check of the other files
import shutil
import subprocess
import tempfile

HEAD = "apiVersion: v1\nkind: Pod\n"
for t in ("metadata:\n  name: {{ .Release.Name }}\n", "metadata: {name: {{ .n }}}\n", "spec:\n  ports: {{ .Values.ports }}\n"):
    try:
        k8s.yaml_docs(HEAD + t)
        check("template refused", False, t)
    except ValueError:
        check("template refused", True)
folder = tempfile.mkdtemp()
for name, text in (("a-template.yaml", "{{- if .Values.x }}\n" + HEAD + "{{- end }}\n"),
                   ("z-role.yaml", "apiVersion: v1\nkind: ClusterRole\nmetadata: {name: r}\nrules:\n- {verbs: ['*'], resources: ['*']}\n"),
                   ("z-pod.json", '{"apiVersion": "v1", "kind": "Pod", "spec": {"containers": [{"securityContext": {"privileged": true}}]}}')):
    with open(os.path.join(folder, name), "w") as f:
        f.write(text)
out = subprocess.run([sys.executable, path, "files"], env=dict(os.environ, VORWATCH_PAR_ROOTS=folder),
                     capture_output=True, text=True).stdout
check("template reported", "a-template.yaml could not be read" in out, out)
check("no crash", "crashed" not in out, out)
check("other files still checked", "every verb" in out, out)
check("privileged in one-line JSON", "privileged container" in out, out)
shutil.rmtree(folder)

_c = importlib.machinery.SourceFileLoader("conf", os.path.join(os.path.dirname(path), "vorwatch-confscan"))
conf = importlib.util.module_from_spec(importlib.util.spec_from_loader("conf", _c))
_c.exec_module(conf)
for text in ("    securityContext: {privileged: true}\n", "  - {name: a, securityContext: {privileged: True}}\n",
             "  securityContext: {runAsUser: 1, \"privileged\": true}\n", "      privileged: true\n"):
    check("one-line privileged " + text.strip(), "k-priv" in {k for k, _ in conf.kubernetes(text)})
    check("one-line privileged, compose " + text.strip(), "c-priv" in {k for k, _ in conf.compose(text)})
for text in ("    securityContext: {privileged: false}\n", "  image: x  # not {privileged: true}\n", "  # privileged: true\n",
             "  isprivileged: true\n"):
    check("not privileged " + text.strip(), "k-priv" not in {k for k, _ in conf.kubernetes(text)})

check("every key has a description", all(len(v) == 5 for v in k8s.K.values()))
check("self-test", k8s.self_test() is None, k8s.self_test())
print("\n%d failed" % failed)
sys.exit(1 if failed else 0)
