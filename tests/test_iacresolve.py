"""Parameters, variables and references in CloudFormation, ARM, Bicep and Helm are resolved; what cannot be
worked out is listed, not read as clean. Own cases. python -I test_iacresolve.py"""
import importlib.machinery, importlib.util, json, os, sys, tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
_l = importlib.machinery.SourceFileLoader("conf", os.path.join(BIN, "vorwatch-confscan"))
conf = importlib.util.module_from_spec(importlib.util.spec_from_loader("conf", _l))
_l.exec_module(conf)
tpl = conf.tpl


def run(kind, text, path=None):
    del tpl.UNSURE[:]
    args = (text, path) if kind == "helm" else (text,)
    return {k for k, _ in conf.RULES[kind](*args)}, bool(tpl.UNSURE)


def cfn(default, ref):
    head = "Parameters:\n  P:\n    Type: String\n" + ("    Default: %s\n" % default if default else "")
    return head + "Resources:\n  D:\n    Type: AWS::RDS::DBInstance\n    Properties:\n      StorageEncrypted: true\n      PubliclyAccessible: %s\n" % ref


def cfnj(default):
    return json.dumps({"Parameters": {"P": default}, "Resources": {"D": {"Type": "AWS::RDS::DBInstance",
                       "Properties": {"StorageEncrypted": True, "PubliclyAccessible": {"Ref": "P"}}}}})


def arm(params, value):
    return json.dumps({"parameters": params, "variables": {"v": "[parameters('p')]"}, "resources": [
        {"type": "Microsoft.Storage/storageAccounts", "name": "a", "properties": {"allowBlobPublicAccess": value}}]})


def bicep(head, value):
    return head + "resource a 'Microsoft.Storage/storageAccounts@2023-01-01' = {\n  properties: {\n    allowBlobPublicAccess: %s\n  }\n}\n" % value


with tempfile.TemporaryDirectory() as chart:
    os.mkdir(os.path.join(chart, "templates"))
    open(os.path.join(chart, "Chart.yaml"), "w").close()
    with open(os.path.join(chart, "values.yaml"), "w") as f:
        f.write("bad: true\ngood: false\n")
    pod = os.path.join(chart, "templates", "p.yaml")

    def helm(name):
        return "apiVersion: v1\nkind: Pod\n      privileged: {{ .Values.%s }}\n" % name

    # (kind, public/bad, safe, cannot be known, rule)
    CASES = [
        ("cloudformation", cfn("true", "!Ref P"), cfn("false", "!Ref P"), cfn("", "!Ref P"), "cl-public"),
        ("cloudformation", cfnj({"Default": True}), cfnj({"Default": False}), cfnj({}), "cl-public"),
        ("arm", arm({"p": {"defaultValue": True}}, "[variables('v')]"), arm({"p": {"defaultValue": False}}, "[variables('v')]"),
         arm({"p": {}}, "[variables('v')]"), "cl-public"),
        ("bicep", bicep("param p bool = true\nvar v = p\n", "v"), bicep("param p bool = false\nvar v = p\n", "v"),
         bicep("param p bool\nvar v = p\n", "v"), "cl-public"),
        ("helm", helm("bad"), helm("good"), helm("absent"), "k-priv"),
    ]
    for kind, bad, good, unknown, key in CASES:
        got, left = run(kind, bad, pod)
        assert key in got and not left, (kind, "bad", got, left)
        got, left = run(kind, good, pod)
        assert key not in got and not left, (kind, "good", got, left)
        got, left = run(kind, unknown, pod)
        assert key not in got and left, (kind, "unknown", got, left)

    # the scan itself must say so
    class Run:
        sys_root, finds, stats, errs = os.path.join(chart, "none"), [], [], []

        def read(self, p, _):
            with open(p, encoding="utf-8") as f:
                return f.read()

        def err(self, _, text):
            self.errs.append(text)

        def roots(self, _):
            return [chart]

        def walk(self, root, _, **kw):
            return os.walk(root)

        def find(self, *a):
            self.finds.append(a)

    with open(pod, "w") as f:
        f.write(helm("absent"))
    r = Run()
    conf.scan(r)
    assert any("values not known" in e for e in r.errs), r.errs
print("ok  iacresolve")
