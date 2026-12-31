"""A cpanfile or Podfile with no lock file is listed as not checked, never silently skipped. No network."""
import os
import subprocess
import sys
import tempfile

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def scan(files):
    with tempfile.TemporaryDirectory() as top:
        os.mkdir(os.path.join(top, ".git"))
        for name, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(top, name)), exist_ok=True)
            with open(os.path.join(top, name), "w", encoding="utf-8") as f:
                f.write(text)
        env = dict(os.environ, VORWATCH_LIB_ROOTS=top, VORWATCH_OFFLINE="true", HOME=top, USERPROFILE=top,
                   VORWATCH_LIB_CACHE=os.path.join(top, "c.json"))
        out = subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-libscan")], env=env,
                             capture_output=True, text=True, timeout=120).stdout
        return [line for line in out.splitlines() if line.startswith("GAP")]


CPAN = "requires 'perl', '5.010';\nrequires 'Plack', '>= 1.0';\non 'test' => sub {\n    test_requires \"Test::More\";\n};\n# requires 'Commented';\n"
PODS = "target 'App' do\n  pod 'AFNetworking', '~> 2.5'\n  pod 'Mine', :path => '../mine'\n  # pod 'Commented'\nend\n"

got = scan({"a/cpanfile": CPAN, "b/Podfile": PODS})
cpan = [line for line in got if "cpanfile" in line]
pods = [line for line in got if "Podfile" in line]
assert len(cpan) == 1 and "2 module(s) not checked" in cpan[0] and "Plack, Test::More" in cpan[0], got
assert len(pods) == 1 and "1 pod(s) not checked" in pods[0] and "(AFNetworking)" in pods[0], got

got = scan({"a/cpanfile": CPAN, "a/cpanfile.snapshot": "# carton\nDISTRIBUTIONS\n", "b/Podfile": PODS, "b/Podfile.lock": "PODS:\n"})
assert not [line for line in got if "there is no" in line], got
print("ok  bare locks")
