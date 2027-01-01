"""status folds repeated unreadable-file lines into one; report still lists every file"""
import os, subprocess, tempfile

BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin", "vorwatch")
d = tempfile.mkdtemp()
with open(os.path.join(d, "libs-error-state.txt"), "w") as f:
    f.write("".join("could not read /srv/x%d/package.json: JSONDecodeError\n" % i for i in range(5)))
env = dict(os.environ, VORWATCH_DIR=d, VORWATCH_OFFLINE="true")


def run(cmd):
    return subprocess.run(["bash", BIN, cmd], env=env, capture_output=True, text=True, timeout=120).stdout


status, report = run("status"), run("report")
assert status.count("could not read /srv/x") == 1, status
assert "and 4 more like it" in status, status
assert all("/srv/x%d/" % i in report for i in range(5)), report[-3000:]
print("ok")
