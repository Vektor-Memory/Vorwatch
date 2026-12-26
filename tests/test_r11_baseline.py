"""The key file in the baseline is the one of the account the checks run as. "sudo vorwatch baseline" recorded the
authorized_keys of the person who typed sudo, root's scheduled check then hashed root's, and reported a changed file that
nobody had changed. Everything here is in a temporary folder, with stand-ins for getent and sudo."""
import os
import shutil
import subprocess
import sys
import tempfile

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
if not hasattr(os, "geteuid") or not shutil.which("bash"):
    print("skipped: needs Linux")
    sys.exit(0)
failed = 0


def report(name, ok, got=""):
    global failed
    failed += not ok
    print("%s  %s%s" % ("ok  " if ok else "FAIL", name, "" if ok else ": %s" % (got,)))


with tempfile.TemporaryDirectory() as d:
    own, person, fake, data = (os.path.join(d, n) for n in ("own", "person", "bin", "data"))
    for home, key in ((own, "ssh-ed25519 AAAAown"), (person, "ssh-ed25519 AAAAperson")):
        os.makedirs(os.path.join(home, ".ssh"))
        with open(os.path.join(home, ".ssh", "authorized_keys"), "w") as f:
            f.write(key + "\n")
    os.makedirs(fake)
    os.makedirs(data)
    stubs = {"getent": '#!/bin/sh\ncase "$2" in vwtest) echo "vwtest:x:4242:4242::%s:/bin/sh" ;; %d) echo "me:x:%d:0::%s:/bin/sh" ;; esac\n'
                       % (person, os.geteuid(), os.geteuid(), own),
             "sudo": '#!/bin/sh\n[ "$1" = -n ] && shift\nexec "$@"\n', "docker": "#!/bin/sh\nexit 1\n"}
    for name, text in stubs.items():
        with open(os.path.join(fake, name), "w") as f:
            f.write(text)
        os.chmod(os.path.join(fake, name), 0o755)
    env = {"PATH": fake + ":" + os.environ.get("PATH", "/usr/bin:/bin"), "HOME": own, "VORWATCH_DIR": data,
           "VORWATCH_CONFIG": os.path.join(d, "none.conf"), "VORWATCH_CLOUD_CONF": os.path.join(d, "cloud.conf")}

    def baseline(**more):
        r = subprocess.run(["bash", os.path.join(BIN, "vorwatch"), "baseline"], capture_output=True, text=True, timeout=120,
                           env=dict(env, **more), stdin=subprocess.DEVNULL)
        try:
            with open(os.path.join(data, "baseline.txt")) as f:
                return [l.split()[1] for l in f if l.rstrip().endswith("authorized_keys")], r.stdout + r.stderr
        except OSError:
            return None, r.stdout + r.stderr

    scheduled, out = baseline()
    report("a scheduled run hashes the key file of its own account", scheduled == [own + "/.ssh/authorized_keys"], (scheduled, out[-400:]))
    typed, out = baseline(SUDO_USER="vwtest")
    report("a baseline taken with sudo records the same file", typed == scheduled, (typed, out[-400:]))
print("%d failed" % failed)
sys.exit(1 if failed else 0)
