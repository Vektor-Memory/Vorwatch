"""Fixed versions listed by libscan: only newer ones, by each ecosystem's own ordering, and no crash on a long number."""
import importlib.machinery, importlib.util, os, sys
sys.dont_write_bytecode = True
path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-libscan")
loader = importlib.machinery.SourceFileLoader("libscan_order", path)
libscan = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(libscan)


def fixed(eco, installed, *versions):
    detail = {"affected": [{"package": {"name": "p"}, "ranges": [{"events": [{"fixed": v} for v in versions]}]}]}
    return libscan.fixed_of(detail, eco, "p", installed)


assert fixed("Julia", "1.2.3+0", "1.2.3+1") == "1.2.3+1"
assert fixed("Julia", "1.2.3+1", "1.2.3+1") == "no fix listed"
assert fixed("CRAN", "1.2.9", "1.2-18") == "1.2-18"
assert fixed("npm", "1" * 5000, "2.0.0") == "no fix listed"
assert fixed("npm", "1.0." + "1" * 5000, "2.0.0") == "2.0.0"
assert fixed("npm", "1.5.0", "1.4.0", "2.0.0") == "2.0.0"
print("ok: fixed version order")
