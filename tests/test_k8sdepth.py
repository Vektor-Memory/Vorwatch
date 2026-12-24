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

check("every key has a description", all(len(v) == 5 for v in k8s.K.values()))
check("self-test", k8s.self_test() is None, k8s.self_test())
print("\n%d failed" % failed)
sys.exit(1 if failed else 0)
