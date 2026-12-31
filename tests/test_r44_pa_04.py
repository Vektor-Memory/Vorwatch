"""A secret sent as a URL-encoded subscript, as a form or a query string sends it (user%5Bpassword%5D=value, the
encoded form of user[password]=value), was printed: the %5B before the name stopped the name=value rule. Fake values only."""
import importlib.machinery
import importlib.util
import os
import sys
import time

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("vwc_pa04", os.path.join(BIN, "vorwatch-cloud"))
vwc = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(vwc)

V = "Zq7Fake" + "Val9xKp2"
LINES = ("GET /login?user%%5Bpassword%%5D=%s&commit=Sign HTTP/1.1", "user%%5bpassword%%5d=%s",
         "body=user%%5Bpassword%%5D%%3D%s%%26x%%3D1", "account%%5Bapi_key%%5D=%s", "user%%5Bauth%%5D%%5Btoken%%5D=%s",
         "u%%255Bpassword%%255D=%s")
failed = [l for l in LINES for f in (vwc.redact_secrets, vwc.redact) if V in f(l % V)]
for keep in ("user%5Bname%5D=bob&x=1", "q%5Bsort%5D=asc"):
    if vwc.redact_secrets(keep) != keep:
        failed.append(keep)
began = time.monotonic()
vwc.redact_secrets("%5Bpassword%5D%5B" * 20000)
if time.monotonic() - began > 5:
    failed.append("slow")
print("FAIL %s" % failed if failed else "ok   URL-encoded subscripts named for a secret are masked")
sys.exit(1 if failed else 0)
