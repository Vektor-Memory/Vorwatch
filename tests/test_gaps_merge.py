"""python test_gaps_merge.py - one reason reported by several areas is one line. No network."""
import importlib.machinery
import importlib.util
import os
import tempfile

path = os.path.join(os.path.dirname(__file__), "..", "bin", "vorwatch-gcommon")
loader = importlib.machinery.SourceFileLoader("gcommon", path)
g = importlib.util.module_from_spec(importlib.util.spec_from_loader("gcommon", loader))
loader.exec_module(g)

with tempfile.TemporaryDirectory() as d:
    with open(os.path.join(d, "extra-stats.txt"), "w") as f:
        f.write("config\terror\tfolder a\nrepo\terror\tfolder a\nconfig\terror\tfolder a\naccess\terror\tfolder b\n")
    got = [l for l in g.state_gaps(d) if l.startswith("posture ")]
assert got == ["posture config, repo: folder a", "posture access: folder b"], got
loader = importlib.machinery.SourceFileLoader("pcommon", os.path.join(os.path.dirname(path), "vorwatch-pcommon"))
p = importlib.util.module_from_spec(importlib.util.spec_from_loader("pcommon", loader))
loader.exec_module(p)

# a large binary file is not "partly checked text"; a large text file still is
with tempfile.TemporaryDirectory() as d:
    run = p.Run()
    for name, data in (("video", b"\0" * (p.MAX_READ + 10)), ("text", b"a" * (p.MAX_READ + 10))):
        with open(os.path.join(d, name), "wb") as f:
            f.write(data)
        run.read(os.path.join(d, name), "secrets")
    said = [e[1] for e in run.errors]
    assert len(said) == 1 and "text is larger" in said[0], said
print("OK")
