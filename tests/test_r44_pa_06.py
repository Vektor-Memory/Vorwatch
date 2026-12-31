"""A long run with no space and many "://x:" in it (a 120 KB line took 12 s in vorwatch-cloud scrub and every report
that masks through redact_secrets, 1 MB about 14 minutes): the address-password rule searched from each "://x:" to the
end of the run for an @. Same answers as before for real addresses. Synthetic text only."""
import importlib.machinery
import importlib.util
import os
import sys
import time

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("vwc_pa06", os.path.join(BIN, "vorwatch-cloud"))
vwc = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(vwc)

failed = []
began = time.monotonic()
vwc.redact_secrets("a://b:" * 20000)
took = time.monotonic() - began
if took > 3:
    failed.append("slow: %.1f s" % took)
V = "Zq7Fake" + "Val9xKp2"
for line in ("https://user:%s@host/x", "redis://:%s@h:6379/0", "ftp://u:p@%s@h", "http://h:80/a?x=ftp://u:%s@h2",
             "\"postgres://u:%s@db/x\""):
    if V in vwc.redact_secrets(line % V):
        failed.append(line)
for keep in ("https://h:8080/x@y", "http://h:443 and a@b", "see http://h:80/"):
    if vwc.redact_secrets(keep) != keep:
        failed.append(keep)
print("FAIL %s" % failed if failed else "ok   address passwords masked in linear time")
sys.exit(1 if failed else 0)
