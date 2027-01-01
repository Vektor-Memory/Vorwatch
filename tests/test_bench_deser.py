"""The benchmark scorer matches OWASP's "deserialization" to Vorwatch's finding; unsafe loading of request data is flagged, safe loading is not."""
import csv, importlib.machinery, importlib.util, os, shutil, sys, tempfile, types
sys.dont_write_bytecode = True
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, path)
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(mod)
    return mod


bench = load("vw_bench", os.path.join(ROOT, "benchmarks", "bench.py"))
HEAD = "import pickle, json, yaml\nfrom flask import request\ndef f():\n    v = request.args.get('v')\n    "
CASES = {"BenchmarkTest00001": ("true", HEAD + "return pickle.loads(v)\n"),
         "BenchmarkTest00002": ("true", HEAD + "return yaml.load(v, Loader=yaml.Loader)\n"),
         "BenchmarkTest00003": ("false", HEAD + "return json.loads(v)\n"),
         "BenchmarkTest00004": ("false", HEAD + "return yaml.safe_load(v)\n"),
         "BenchmarkTest00005": ("false", HEAD + "return pickle.loads(b'fixed')\n")}

with tempfile.TemporaryDirectory() as src:
    os.mkdir(os.path.join(src, "testcode"))
    for name, (_, text) in CASES.items():
        with open(os.path.join(src, "testcode", name + ".py"), "w") as f:
            f.write(text)
    with open(os.path.join(src, "expectedresults-0.1.csv"), "w", newline="") as f:
        csv.writer(f).writerows([[n, "deserialization", real, "502"] for n, (real, _) in CASES.items()])
    bench.repo = lambda key, data, s=None: src                       # no pinned checkout here
    result = bench.owasp("owasp-python", types.SimpleNamespace(src=src, data=src), os.path.join(ROOT, "bin"))

got = result["tools"]["Vorwatch default"]["all"]
assert (got["TP"], got["FN"], got["FP"], got["TN"]) == (2, 0, 0, 3), got
print("ok: unsafe loading is scored as caught, safe loading stays quiet")

# Java calls its null rule "nullderef"; the Juliet scorer must count it as CWE-476
assert bench.category("nullderef", "java") == bench.CWECAT[476]
print("ok: the Java null rule counts for CWE-476")
