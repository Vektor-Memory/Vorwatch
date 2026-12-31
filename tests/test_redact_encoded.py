"""Made-up secrets in subscript, URL-encoded and positional-argument shapes: masked in every list the outputs use."""
import importlib.machinery
import importlib.util
import os
import sys

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
loader = importlib.machinery.SourceFileLoader("vwc", os.path.join(ROOT, "bin", "vorwatch-cloud"))
vwc = importlib.util.module_from_spec(importlib.util.spec_from_loader("vwc", loader))
loader.exec_module(vwc)

V = "Zq8vLm2p" + "Tr9kXw4"
LEAKY = (
    'config["password"] = "{v}"', 'os.environ["API_TOKEN"]="{v}"', "password+={v}",
    "password%3A%20{v}", "%22client_secret%22%3A%22{v}%22", "postgres%3A%2F%2Fu%3A{v}%40db",
    "useradd -p {v} bob", "mongosh -u a -p {v}", "vault login {v}", "net user bob {v} /add",
    "net use z: \\\\h\\s {v} /user:a", "openssl passwd -1 {v}", 'ConvertTo-SecureString "{v}" -AsPlainText',
    'restic --password-command "echo {v}"',
)
KEPT = (
    "vault login -method=userpass username=bob", "net user bob /delete", "useradd -m bob",
    "openssl passwd -6 -stdin", "ConvertTo-SecureString $value -AsPlainText", 'config["name"] = "example"',
)

bad = []
for form in LEAKY:
    text = form.replace("{v}", V)
    for f in (vwc.redact_secrets, vwc.redact):
        if V in f(text):
            bad.append("%s leaks: %s" % (f.__name__, form))
for text in KEPT:
    if vwc.redact_secrets(text) != text:
        bad.append("changed: %s -> %s" % (text, vwc.redact_secrets(text)))
print("\n".join(bad) or "ok: encoded and argument secrets are masked")
sys.exit(1 if bad else 0)
