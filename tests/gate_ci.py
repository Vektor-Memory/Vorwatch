"""vorwatch ci --fail-on HIGH over a few files, for tests/test_r15_gate.py."""
import json,os,subprocess,sys,tempfile
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
def write(root, files):
    for rel, text in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)


def ci(files):
    """(exit code, findings, log) of vorwatch ci --fail-on HIGH"""
    with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as out:
        write(root, files)
        env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
        p = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-ci"), root, "--out", out, "--fail-on", "HIGH"],
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300, env=env)
        with open(os.path.join(out, "vorwatch-triage.json"), encoding="utf-8") as f:
            found = [(e["sev"], e["tier"], os.path.basename(e["path"]), e["line"], e["what"]) for e in json.load(f)["findings"]]
        return p.returncode, found, p.stdout + p.stderr
