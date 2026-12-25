#!/usr/bin/env python3
"""Alpine and RPM host packages; CloudFormation, ARM, Bicep, Helm and the extra compose, Dockerfile, pod and Terraform rules.

Offline: the OSV calls are replaced by a small fake."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")
os.environ["VORWATCH_DIR"] = tempfile.mkdtemp(prefix="vw-easy-")
for k in ("VORWATCH_OFFLINE", "VORWATCH_APK_DB", "VORWATCH_OSV_BASE"):
    os.environ.pop(k, None)


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


lib = load("vorwatch-libscan")
image = load("vorwatch-imagescan")
conf = load("vorwatch-confscan")
FAILED = []


def check(name, ok, detail=""):
    if not ok:
        FAILED.append(name)
        print("FAIL", name, detail)


# ---------------------------------------------------------------- hosts
ASKED = []


def fake(releases):
    """OSV for openssl only, fixed in 3.0.2 (apk) or 1:3.0.2-1.el9 (rpm)"""
    def post(path, body, timeout=40):
        if path == "/query":
            return {"vulns": [{"id": "GHSA-canary"}]}
        out = []
        for q in body["queries"]:
            eco, name = q["package"]["ecosystem"], q["package"]["name"]
            ASKED.append((eco, name, q["version"]))
            hit = eco in releases and name == "openssl" and (q["version"] == "0" or "3.0.1" in q["version"])
            out.append({"vulns": [{"id": "TEST-1"}, {"id": "TEST-2"}]} if hit else {})
        return {"results": out}

    def get(path, timeout=20):
        eco = next(iter(releases))
        if eco.startswith("Red Hat"):
            eco = "Red Hat:enterprise_linux:9::baseos"
        fixed = [{"fixed": "3.0.2-r0" if eco.startswith("Alpine") else "1:3.0.2-1.el9"}] if path.endswith("TEST-1") else []
        return {"id": path.rsplit("/", 1)[1], "aliases": ["CVE-2000-0001"], "affected": [
            {"package": {"ecosystem": eco, "name": "openssl"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}] + fixed}]}]}
    image.libscan.post, image.libscan.get = post, get
    lib.image_scanner = lambda: image


def host(info, rows="", code=0):
    def run(argv):
        return code, rows, "boom" if code else ""
    return "\n".join(lib.system_scan(info, run, lambda t: True, lambda: 1))


db = os.path.join(os.environ["VORWATCH_DIR"], "installed")
with open(db, "w", newline="\n") as f:
    f.write("P:libssl3\nV:3.0.1-r0\no:openssl\n\nP:musl\nV:1.2.4-r2\no:musl\n")
os.environ["VORWATCH_APK_DB"] = db
fake({"Alpine:v3.19": 1})
got = host({"ID": "alpine", "VERSION_ID": "3.19.1"})
check("apk finding by source package", "FIND\talpine 3.19.1\tlibssl3\t3.0.1-r0\tTEST-1" in got and "3.0.2-r0\tapk\tCVE-2000-0001" in got, got)
check("apk clean package and no-fix advisory", "FIND\talpine 3.19.1\tmusl" not in got and "TEST-2" not in got and "NOTE\t1 advisory" in got, got)
check("apk counted", "STAT\talpine 3.19.1\t2\t" in got and "ERR" not in got, got)
got = host({"ID": "alpine", "VERSION_ID": "9.9"})
check("release without data is not clean", "were NOT checked" in got and "STAT" not in got, got)

rpm = "openssl-libs\t1:3.0.1-5.el9\topenssl-3.0.1-5.el9.src.rpm\ngpg-pubkey\tx-1\t(none)\nbash\t5.1-9.el9\tbash-5.1-9.el9.src.rpm\n"
for ident, eco in (("rocky", "Rocky Linux:9"), ("almalinux", "AlmaLinux:9"), ("rhel", "Red Hat:enterprise_linux:9::baseos")):
    fake({eco: 1})
    got = host({"ID": ident, "VERSION_ID": "9.3"}, rpm)
    check(ident + " finding", "FIND\t%s 9.3\topenssl-libs\t1:3.0.1-5.el9\tTEST-1" % ident in got and "1:3.0.2-1.el9\tdnf" in got, got)
    got = host({"ID": ident, "VERSION_ID": "9.3"}, rpm.replace("1:3.0.1-5.el9", "1:3.0.2-1.el9"))
    check(ident + " upgraded is not reported", "FIND" not in got, got)
got = host({"ID": "rocky", "VERSION_ID": "9.3"}, "", 1)
check("rpm failure is said", got.startswith("ERR") and "NOT checked" in got, got)


def down(*a, **k):
    raise OSError("unreachable")


image.libscan.post = down
got = host({"ID": "alpine", "VERSION_ID": "3.19"})
check("offline is said", got.startswith("ERR") and "NOT checked" in got, got)
check("versions", image.compare("Alpine:v3.19", "1.36.1-r15", "1.36.1-r17") < 0 and image.compare("Alpine:v3.19", "3.0.10-r0", "3.0.9-r5") > 0
      and image.compare("Rocky Linux:9", "1:1.0-1.el9", "2.0-1.el9") > 0 and image.compare("AlmaLinux:9", "2.34-290.el9_9", "2.34-290.el9_9.2") < 0
      and image.compare("Red Hat:9", "1.0~rc1-1", "1.0-1") < 0)


# ---------------------------------------------------------------- settings files
def keys(kind, text):
    return sorted({k for k, _ in conf.RULES[kind](text)})


def cfn(kind, props):
    return "Resources:\n  X:\n    Type: %s\n    Properties:\n%s" % (kind, "".join("      %s\n" % p for p in props.split("\n")))


def bicep(kind, props):
    return "resource r '%s@2023-01-01' = {\n  name: 'x'\n  properties: {\n%s\n  }\n}\n" % (kind, props)


def arm(kind, props):
    return '{"resources": [{"type": "%s", "name": "x", "properties": %s}]}' % (kind, props)


CASES = [  # kind, rule, vulnerable, safe
    ("cloudformation", "cl-public", cfn("AWS::RDS::DBInstance", "PubliclyAccessible: true\nStorageEncrypted: true"),
     cfn("AWS::RDS::DBInstance", "PubliclyAccessible: !Ref Open\nStorageEncrypted: true")),
    ("cloudformation", "cl-enc", cfn("AWS::EC2::Volume", "Size: 10"), cfn("AWS::EC2::Volume", "Size: 10\nEncrypted: true")),
    ("cloudformation", "cl-open", cfn("AWS::EC2::SecurityGroup", "SecurityGroupIngress:\n  - IpProtocol: tcp\n    FromPort: 22\n    ToPort: 22\n    CidrIp: 0.0.0.0/0"),
     cfn("AWS::EC2::SecurityGroup", "SecurityGroupIngress:\n  - IpProtocol: tcp\n    FromPort: 443\n    ToPort: 443\n    CidrIp: 0.0.0.0/0")),
    ("cloudformation", "cl-admin", cfn("AWS::IAM::Policy", "PolicyDocument:\n  Statement:\n    - Effect: Allow\n      Action: '*'\n      Resource: '*'"),
     cfn("AWS::IAM::Policy", "PolicyDocument:\n  Statement:\n    - Effect: Allow\n      Action: s3:GetObject\n      Resource: !Sub arn:aws:s3:::${B}/*")),
    ("cloudformation", "cl-anyone", cfn("AWS::SQS::QueuePolicy", "PolicyDocument:\n  Statement:\n    - Effect: Allow\n      Principal: '*'\n      Action: sqs:SendMessage"),
     cfn("AWS::SQS::QueuePolicy", "PolicyDocument:\n  Statement:\n    - Effect: Allow\n      Principal:\n        Service: sns.amazonaws.com\n      Action: sqs:SendMessage")),
    ("cloudformation", "cl-secret", cfn("AWS::RDS::DBInstance", "MasterUserPassword: Sup3rS3cretValue\nStorageEncrypted: true"),
     cfn("AWS::RDS::DBInstance", "MasterUserPassword: !Sub '{{resolve:secretsmanager:x}}'\nStorageEncrypted: true")),
    ("cloudformation", "cl-plain", cfn("AWS::ElasticLoadBalancingV2::Listener", "Protocol: HTTP\nDefaultActions:\n  - Type: forward"),
     cfn("AWS::ElasticLoadBalancingV2::Listener", "Protocol: HTTP\nDefaultActions:\n  - Type: redirect")),
    ("cloudformation", "cl-imds", '{"Resources": {"X": {"Type": "AWS::EC2::Instance", "Properties": {"MetadataOptions": {"HttpTokens": "optional"}}}}}',
     '{"Resources": {"X": {"Type": "AWS::EC2::Instance", "Properties": {"MetadataOptions": {"HttpTokens": "required"}}}}}'),
    ("cloudformation", "cl-priv", cfn("AWS::ECS::TaskDefinition", "ContainerDefinitions:\n  - Name: a\n    Privileged: true"),
     cfn("AWS::ECS::TaskDefinition", "ContainerDefinitions:\n  - Name: a\n    Privileged: false")),
    ("arm", "cl-public", arm("Microsoft.Storage/storageAccounts", '{"allowBlobPublicAccess": true}'),
     arm("Microsoft.Storage/storageAccounts", '{"allowBlobPublicAccess": "[parameters(\'p\')]"}')),
    ("arm", "cl-open", arm("Microsoft.Network/networkSecurityGroups", '{"securityRules": [{"properties": {"direction": "Inbound", "access": "Allow", "sourceAddressPrefix": "*", "destinationPortRange": "3389"}}]}'),
     arm("Microsoft.Network/networkSecurityGroups", '{"securityRules": [{"properties": {"direction": "Inbound", "access": "Deny", "sourceAddressPrefix": "*", "destinationPortRange": "3389"}}]}')),
    ("arm", "cl-plain", arm("Microsoft.Web/sites", '{"httpsOnly": false}'), arm("Microsoft.Web/sites", '{"httpsOnly": true}')),
    ("arm", "cl-secret", '{"parameters": {"adminPassword": {"type": "secureString", "defaultValue": "Passw0rd!x"}}, "resources": []}',
     '{"parameters": {"adminPassword": {"type": "secureString"}}, "resources": []}'),
    ("bicep", "cl-tls", bicep("Microsoft.Storage/storageAccounts", "    minimumTlsVersion: 'TLS1_0'"),
     bicep("Microsoft.Storage/storageAccounts", "    minimumTlsVersion: 'TLS1_2'")),
    ("bicep", "cl-auth", bicep("Microsoft.ContainerRegistry/registries", "    adminUserEnabled: true // comment"),
     bicep("Microsoft.ContainerRegistry/registries", "    adminUserEnabled: useAdmin")),
    ("bicep", "cl-open", bicep("Microsoft.Sql/servers/firewallRules", "    startIpAddress: '0.0.0.0'\n    endIpAddress: '255.255.255.255'"),
     bicep("Microsoft.Sql/servers/firewallRules", "    startIpAddress: '0.0.0.0'\n    endIpAddress: '0.0.0.0'")),
    ("bicep", "cl-secret", "@secure()\nparam adminPassword string = 'Passw0rd!x'\n", "@secure()\nparam adminPassword string\n"),
    ("compose", "c-root-mount", "      - /etc:/host-etc\n", "      - /etc/app/conf:/conf:ro\n"),
    ("compose", "c-kcap", "    cap_add:\n      - SYS_PTRACE\n", "    cap_drop:\n      - NET_ADMIN\n"),
    ("compose", "c-ns", "    ipc: host\n", "    ipc: private\n"),
    ("compose", "c-noauth", "      POSTGRES_HOST_AUTH_METHOD: trust\n", "      POSTGRES_HOST_AUTH_METHOD: scram-sha-256\n"),
    ("dockerfile", "df-uid0", "FROM a:1\nRUN useradd -o -u 0 boss\nUSER app\n", "FROM a:1\nRUN useradd -u 1001 app\nUSER app\n"),
    ("dockerfile", "df-nopasswd", "FROM a:1\nRUN echo 'app ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers\n", "FROM a:1\nRUN rm -f /etc/sudoers.d/NOPASSWD\n"),
    ("kubernetes", "k-rootfs", "  volumes:\n    - name: h\n      hostPath:\n        path: /\n", "  volumes:\n    - name: h\n      hostPath:\n        path: /var/log/app\n"),
]
for kind, rule, bad, good in CASES:
    check("%s %s found" % (kind, rule), rule in keys(kind, bad), keys(kind, bad))
    check("%s %s safe" % (kind, rule), rule not in keys(kind, good), keys(kind, good))

found = lambda t: {conf.R[k][1] for k, _ in conf.terraform(t)}
for attr, kind, bad, good in (("pid_mode", "aws_ecs_task_definition", '"host"', '"task"'), ("ipc_mode", "aws_ecs_task_definition", '"host"', '"none"'),
                              ("mfa_configuration", "aws_cognito_user_pool", '"OFF"', '"ON"'), ("local_auth_enabled", "azurerm_cognitive_account", "true", "false"),
                              ("shared_access_key_enabled", "azurerm_storage_account", "true", "false")):
    a, b = ('resource "%s" "a" {\n  %s = %s\n}\n' % (kind, attr, v) for v in (bad, good))
    check("terraform " + attr, len(found(a) - found(b)) == 1, found(a) - found(b))

# a chart template is read with values.yaml
chart = tempfile.mkdtemp(prefix="vw-easy-chart-")
os.mkdir(os.path.join(chart, "templates"))
with open(os.path.join(chart, "Chart.yaml"), "w") as f:
    f.write("apiVersion: v2\nname: x\n")
TEMPLATE = ("apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      hostNetwork: {{ .Values.hostNet }}\n"
            "      containers:\n        - name: a\n          securityContext:\n            {{- toYaml .Values.sc | nindent 12 }}\n"
            "{{- if .Values.debug }}\n          env:\n            - name: DB_PASSWORD\n              value: hunter2hunter2\n{{- end }}\n")
target = os.path.join(chart, "templates", "d.yaml")
open(target, "w").write(TEMPLATE)
for values, want in (("hostNet: true\ndebug: true\nsc:\n  privileged: true\n", {"k-priv": 10, "k-host": 6, "k-secret": 13}),
                     ("hostNet: false\ndebug: false\nsc:\n  privileged: false\n", {})):
    open(os.path.join(chart, "values.yaml"), "w").write(values)
    conf.tpl.chart_values.__defaults__[0].clear()
    got = dict(conf.helm(TEMPLATE, target))
    check("helm values " + values[:13], got == want, got)
check("kinds", conf.kind_of(target, lambda p: TEMPLATE) == "helm" and conf.kind_of("x/main.bicep", None) == "bicep")

print("FAILED: %d" % len(FAILED) if FAILED else "test_easy: all passed (%d settings cases)" % len(CASES))
sys.exit(1 if FAILED else 0)
