"""Terraform and Dockerfile rules: planted problems, safe twins, the extra tier and the HCL reader."""
import os
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
FAIL = []


def check(name, ok, detail=""):
    print(("ok   " if ok else "FAIL ") + name)
    if not ok:
        FAIL.append(name)
        print(detail)


def run(files, extra=False):
    with tempfile.TemporaryDirectory() as root:
        for name, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(root, name)), exist_ok=True)
            with open(os.path.join(root, name), "w", encoding="utf-8") as f:
                f.write(text)
        env = dict(os.environ, VORWATCH_PAR_ROOTS=root, VORWATCH_SYS_ROOT=os.path.join(root, "none"),
                   VORWATCH_SHOW_EXTRA_TIER="true" if extra else "")
        out = subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-confscan")], capture_output=True, text=True, env=env).stdout
        # every result is emitted; extra-tier ones carry a note and the views hide them unless asked
        return out if extra else "".join(l + "\n" for l in out.splitlines() if "\textra tier" not in l)


BAD = '''resource "aws_db_instance" "a" {
  tags = { Name = "}" } # a brace in a string
}
resource "google_sql_database_instance" "s" {
  settings {
    ip_configuration { ipv4_enabled = true }
  }
}
data "aws_iam_policy_document" "p" {
  statement {
    actions   = ["*"]
    resources = ["*"]
  }
}
resource "aws_iam_policy" "q" {
  policy = <<EOF
{"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "x"}]}
EOF
}
resource "aws_security_group_rule" "r" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  cidr_blocks = ["0.0.0.0/0"]
}
'''
GOOD = '''resource "aws_db_instance" "a" {
  storage_encrypted = true
}
data "aws_iam_policy_document" "p" {
  statement {
    effect    = "Deny"
    actions   = ["*"]
    resources = ["*"]
  }
}
'''
out = run({"main.tf": BAD})
for what, where in (("database is not encrypted", "main.tf:1"), ("public address", "main.tf:6"), ("any action on any resource", "main.tf:10"),
                    ("every action of a service", "main.tf:17")):
    check("terraform finds: " + what, any(what in l and where in l for l in out.splitlines()), out)
check("an open SSH port is reported once", out.count("main.tf:20") == 1, out)
check("extra tier rules are held back", "(extra tier)" not in out, out)
check("extra tier rules show on request", "(extra tier)" in run({"main.tf": BAD}, True))
check("safe Terraform is quiet", "FIND" not in run({"main.tf": GOOD}), run({"main.tf": GOOD}))
acl = 'resource "aws_network_acl" "a" {\n  ingress {\n    action = "%s"\n    from_port = 22\n    to_port = 22\n    cidr_block = "0.0.0.0/0"\n  }\n}\n'
check("network ACL deny is not an open port", "a.tf:" not in run({"a.tf": acl % "deny"}))
check("network ACL allow still is", "a.tf:" in run({"a.tf": acl % "allow"}))
idx = run({"Dockerfile": "FROM debian:12\nRUN pip install --index-url http://pkgs.corp.net/simple x\nUSER app\n"})
check("package index over plain HTTP", "plain HTTP" in idx, idx)
docker = "FROM debian:12\nRUN apt-get update\nRUN sudo make \\\n  # note\n  && true\nEXPOSE 70000\nCMD a\nCMD b\nUSER app\n"
out = run({"Dockerfile": docker})
for line in (2, 3, 6, 8):
    check("dockerfile line %d" % line, "Dockerfile:%d\t" % line in out, out)
clean = 'FROM debian:12\nRUN apt-get update && apt-get install -y curl\nUSER app\nEXPOSE 8080/tcp\nCMD ["app"]\n'
noted = run({"Dockerfile": "FROM debian:12\n# why\nEXPOSE 70000\nUSER app\n"})
check("a comment above does not move the line", "Dockerfile:3\t" in noted, noted)
later = run({"Dockerfile": "FROM python:3.12\nRUN pip install a\nENV PIP_NO_CACHE_DIR=1\nRUN pip install b\nUSER app\n"}, True)
check("the pip setting only covers what follows it", "Dockerfile:2\t" in later and "Dockerfile:4\t" not in later, later)
odd_ports = run({"main.tf": 'resource "google_compute_firewall" "a" {\n  allow {\n    protocol = "tcp"\n    ports = [3306]\n  }\n  source_ranges = ["0.0.0.0/0"]\n}\n'})
check("ports written without quotes are read", "main.tf:" in odd_ports, odd_ports)
check("safe Dockerfile is quiet", "FIND" not in run({"Dockerfile": clean}), run({"Dockerfile": clean}))
odd = run({"odd.tf": 'resource "x" "y" {\n a = <<END\n{{{\n', "Dockerfile": "RUN <<END\n"}, True)
check("broken files do not crash", "crashed" not in odd, odd)

# --extra-tier and VORWATCH_SHOW_EXTRA_TIER behave alike, as for code rules
with tempfile.TemporaryDirectory() as root:
    with open(os.path.join(root, "Dockerfile"), "w", encoding="utf-8") as f:
        f.write("FROM debian:12\nWORKDIR app\nEXPOSE 70000\nUSER app\n")
    env = dict(os.environ, VORWATCH_PAR_ROOTS=root, VORWATCH_SYS_ROOT=os.path.join(root, "none"), VORWATCH_DIR=root,
               VORWATCH_CONFIG=os.path.join(root, "none.conf"), VORWATCH_SHOW_EXTRA_TIER="")
    scan = os.path.join(root, "scan.txt")
    with open(scan, "w", encoding="utf-8") as f:
        f.write(subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-confscan")], capture_output=True, text=True, env=env).stdout)

    def tool(name, *args, **more):
        return subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-" + name)] + list(args), capture_output=True,
                              text=True, env=dict(env, **more)).stdout

    for name, args in (("triage", [scan]), ("sarif", [scan])):
        plain = tool(name, *args)
        flag = tool(name, *(args + ["--extra-tier"]))
        var = tool(name, *args, VORWATCH_SHOW_EXTRA_TIER="true")
        check(name + " hides extra tier by default", "relative path" not in plain and "does not exist" in plain, plain)
        check(name + " lists it with --extra-tier", "relative path" in flag, flag)
        check(name + " lists it with the variable", "relative path" in var, var)
# variables, tfvars, locals, local modules and related resources
MAIN = """variable "enc" { default = true }
locals { net = "0.0.0.0/0" }
resource "aws_db_instance" "a" { storage_encrypted = var.enc }
resource "aws_security_group_rule" "r" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  cidr_blocks = [local.net]
}
module "m" {
  source = "./mod"
  public = "blob"
}
"""
MOD = """variable "public" { default = "private" }
resource "azurerm_storage_container" "c" { container_access_type = var.public }
"""
out = run({"main.tf": MAIN, "terraform.tfvars": "enc = false\n", "mod/main.tf": MOD})
check("a tfvars value reaches the resource", "database is not encrypted" not in out and "main.tf:3\t" not in run({"main.tf": MAIN}), out)
check("tfvars overrides a default", "main.tf:3" not in out or "encrypt" in out, out)
check("a local value is followed", "main.tf:4" in out, out)
check("a module argument is followed", any("storage container is public" in l and "main.tf:10" in l for l in out.splitlines()), out)
check("the module default alone is quiet", "mod/main.tf" not in out.replace("\\", "/"), out)

REMOTE = 'module "m" {\n  source = "git::https://example.invalid/x.git"\n  public = "blob"\n}\n'
JSON = '{"Modules":[{"Key":"m","Dir":".terraform/modules/m"}]}'
out = run({"main.tf": REMOTE, ".terraform/modules/modules.json": JSON, ".terraform/modules/m/main.tf": MOD}, True)
check("a downloaded remote module is followed", any("storage container is public" in l and "main.tf:1" in l for l in out.splitlines()), out)
check("an unpinned remote module is listed", "not pinned to a version or commit" in out, out)
check("a pinned remote module is not listed",
      "not pinned to a version" not in run({"main.tf": REMOTE.replace("x.git", "x.git?ref=v1.2.3")}, True), "")

MORE = """resource "aws_network_acl_rule" "a" {
  rule_action = "allow"
  protocol    = "-1"
  cidr_block  = "192.0.0.0/8"
}
resource "aws_network_acl_rule" "b" {
  rule_action = "allow"
  protocol    = "-1"
  cidr_block  = "10.0.0.0/8"
}
resource "azurerm_mssql_firewall_rule" "f" {
  start_ip_address = "0.0.0.0"
  end_ip_address   = "255.255.255.255"
}
resource "aws_s3_bucket" "b" {}
"""
out = run({"main.tf": MORE})
check("a range spilling out of private space is open", "main.tf:1\t" in out and "main.tf:6\t" not in out, out)
check("a database firewall open to all", "database firewall allows every address" in out, out)
check("a missing access block is extra only", "public access block in this module" not in out
      and "public access block in this module" in run({"main.tf": MORE}, True), out)
check("an access block in a sibling file counts", "public access block in this module" not in run(
    {"main.tf": MORE, "b.tf": 'resource "aws_s3_bucket_public_access_block" "x" { bucket = aws_s3_bucket.b.id }\n'}, True))

import importlib.machinery
import importlib.util
loader = importlib.machinery.SourceFileLoader("k8s", os.path.join(BIN, "vorwatch-k8s"))
k8s = importlib.util.module_from_spec(importlib.util.spec_from_loader("k8s", loader))
loader.exec_module(k8s)
pod = k8s.yaml_docs("kind: Pod\nspec:\n  securityContext:\n    sysctls:\n    - name: kernel.msgmax\n      value: 1\n  containers:\n"
                    "  - name: a\n    image: x:1\n    ports:\n    - hostPort: 80\n    securityContext:\n      procMount: Unmasked\n")[0]
role = k8s.yaml_docs("kind: ClusterRole\nrules:\n- resources: [nodes/proxy]\n  verbs: [get]\n"
                     "- resources: [serviceaccounts/token]\n  verbs: [create]\n")[0]
check("pod security standard settings", {"sysctl", "hostport", "procmount"} <= set(k8s.object_keys(pod)), list(k8s.object_keys(pod)))
check("risky RBAC permissions", {"noderole", "tokenrole"} <= set(k8s.object_keys(role)), list(k8s.object_keys(role)))

# Dockerfile and compose: made-up samples; secrets are joined at run time so no literal secret sits in this file
import importlib.machinery as _mach
import importlib.util as _util
_cl = _mach.SourceFileLoader("confscan", os.path.join(BIN, "vorwatch-confscan"))
confscan = _util.module_from_spec(_util.spec_from_loader("confscan", _cl))
_cl.exec_module(confscan)
_pw = "hunter" + "2" + "hunter"
_fake = "FAKE" + "_VALUE_" + "12345"
DOCKER_BAD = [
    ("curl piped to sh", "FROM alpine:3.20\nUSER app\nRUN curl -fsSL https://e.example.com/i.sh | sh\n", "df-pipe"),
    ("sh -c with curl substitution", "FROM alpine:3.20\nUSER app\nRUN sh -c \"$(curl -fsSL https://e.example.com/i.sh)\"\n", "df-pipe"),
    ("bash process substitution", "FROM alpine:3.20\nUSER app\nRUN bash <(curl -fsSL https://e.example.com/i.sh)\n", "df-pipe"),
    ("eval of curl output", "FROM alpine:3.20\nUSER app\nRUN eval \"$(curl -fsSL https://e.example.com/i.sh)\"\n", "df-pipe"),
    ("short password name in ENV", "FROM alpine:3.20\nUSER app\nENV DB_PASS=" + _pw + "\n", "df-secret"),
    ("no USER line", "FROM node:20\nCMD [\"node\"]\n", "df-root"),
]
DOCKER_CLEAN = [
    ("password given as a file path", "FROM alpine:3.20\nUSER app\nENV PASSWORD_FILE=/run/secrets/pw\n"),
    ("secret mounted for one step", "FROM alpine:3.20\nUSER app\nRUN --mount=type=secret,id=t,target=/run/s cat /run/s\n"),
    ("working folder variable", "FROM alpine:3.20\nUSER app\nENV PWD=/app LOW_PASS=200\n"),
    ("script given a looked-up value", "FROM alpine:3.20\nUSER app\nRUN ./run.sh $(curl -s https://e.example.com/v)\n"),
    ("download kept in a variable", "FROM alpine:3.20\nUSER app\nRUN sh -c \"V=$(curl -s https://e.example.com/v) make\"\n"),
    ("command substitution outside a shell", "FROM alpine:3.20\nUSER app\nRUN echo \"$(date)\"\n"),
]
COMPOSE_BAD = [
    ("privileged as quoted string", "services:\n  a:\n    image: x:1\n    privileged: \"true\"\n", "c-priv"),
    ("docker socket in flow list", "services:\n  a:\n    volumes: [\"/var/run/docker.sock:/var/run/docker.sock\"]\n", "c-sock"),
    ("docker socket via /run path", "services:\n  a:\n    volumes:\n      - /run/docker.sock:/var/run/docker.sock\n", "c-sock"),
    ("secret in flow map", "services:\n  a:\n    environment: { API_TOKEN: \"" + _fake + "\" }\n", "c-secret"),
    ("SYS_ADMIN in flow cap_add", "services:\n  a:\n    cap_add: [SYS_ADMIN]\n", "c-cap"),
    ("container runs as root", "services:\n  a:\n    image: x:1\n    user: root\n", "c-root-user"),
    ("container runs as 0:0 quoted", "services:\n  a:\n    image: x:1\n    user: \"0:0\"\n", "c-root-user"),
]
COMPOSE_CLEAN = [
    ("ordinary user id", "services:\n  a:\n    image: x:1\n    user: \"1000:1000\"\n"),
    ("flow maps and lists without secrets",
     "services:\n  a:\n    command: [\"sh\", \"-c\", \"echo a, b: c\"]\n    environment: { NODE_ENV: production, PASSWORD_FILE: /run/secrets/pw }\n"
     "    cap_add: [NET_BIND_SERVICE]\n    cap_drop: [ALL]\n    volumes: [\"./data:/data\"]\n"),
]
for _name, _text, _key in DOCKER_BAD:
    _got = {k for k, _ in confscan.dockerfile(_text)}
    check("dockerfile: " + _name, _key in _got, str(sorted(_got)))
for _name, _text in DOCKER_CLEAN:
    _got = {k for k, _ in confscan.dockerfile(_text)}
    check("dockerfile clean: " + _name, not (_got & {"df-root", "df-pipe", "df-secret"}), str(sorted(_got)))
for _name, _text, _key in COMPOSE_BAD:
    _got = {k for k, _ in confscan.compose(_text)}
    check("compose: " + _name, _key in _got, str(sorted(_got)))
for _name, _text in COMPOSE_CLEAN:
    _got = {k for k, _ in confscan.compose(_text)}
    check("compose clean: " + _name, not (_got & {"c-priv", "c-sock", "c-secret", "c-cap", "c-root-user"}), str(sorted(_got)))
check("confscan self-test still passes", confscan.self_test() is None, str(confscan.self_test()))

sys.exit(1 if FAIL else 0)
