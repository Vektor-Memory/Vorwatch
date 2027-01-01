"""Wolfi and Chainguard are apk systems: their versions are ordered as Alpine's are, not as library releases."""
import importlib.machinery, importlib.util, os, sys
sys.dont_write_bytecode = True
path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-imagescan")
loader = importlib.machinery.SourceFileLoader("imagescan_wolfi", path)
image = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(image)

for eco in ("Wolfi", "Chainguard"):
    assert image.compare(eco, "9.6_p1-r0", "9.6-r1") > 0      # a patch release is newer
    assert image.compare(eco, "1.0_rc1-r0", "1.0-r0") < 0     # a release candidate is older
    assert image.compare(eco, "1.1.1k-r0", "1.1.1-r0") > 0
    detail = {"affected": [{"package": {"ecosystem": eco, "name": "p"}, "ranges": [
        {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9.6_p1-r0"}]}]}]}
    assert image.fixed_for(detail, eco, "p", "9.6-r3")[1] == "9.6_p1-r0"
print("ok: Wolfi and Chainguard version order")
