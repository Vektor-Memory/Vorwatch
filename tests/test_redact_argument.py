"""A secret given as a call argument or piped to chpasswd is masked. Fake values only."""
import importlib.machinery
import importlib.util
import os
import sys

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("vwc_arg", os.path.join(BIN, "vorwatch-cloud"))
vwc = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(vwc)

V = "Zq7Fake" + "Val9xKp2"
LINES = ("define('DB_PASSWORD', '%s');", 'define("API_KEY", "%s");', 'SetPassword("%s")', "client.set_token('%s')",
         "echo root:%s | chpasswd", "printf '%%s\\n' root:%s | chpasswd")
failed = [l for l in LINES for f in (vwc.redact_secrets, vwc.redact) if V in f(l % V)]
for keep in ("define('TOKEN_TTL_NAME', TTL);", "field.setPassword(value)"):
    if vwc.redact_secrets(keep) != keep:
        failed.append(keep)
print("FAIL %s" % failed if failed else "ok   secrets passed as arguments are masked")
sys.exit(1 if failed else 0)
