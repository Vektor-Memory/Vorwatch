"""Optional helm rendering: checksum, hostile charts, limits. A stand-in program takes helm's place; no network."""
import hashlib
import importlib.machinery
import importlib.util
import os
import shutil
import sys
import tempfile

sys.dont_write_bytecode = True
_l = importlib.machinery.SourceFileLoader("t", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-tplrules"))
t = importlib.util.module_from_spec(importlib.util.spec_from_loader("t", _l))
_l.exec_module(t)

if os.name != "posix" or not os.path.isfile("/usr/bin/unshare") or os.system("unshare -rn true 2>/dev/null"):
    print("skip helmrender (needs Linux user namespaces)")
    sys.exit(0)


def why(chart):
    try:
        t.helm_render(chart)
    except ValueError as e:
        return str(e)
    return ""


with tempfile.TemporaryDirectory() as top:
    chart = os.path.join(top, "c")
    os.makedirs(os.path.join(chart, "templates"))
    for name, text in (("Chart.yaml", "name: c\nversion: 1.0.0\napiVersion: v2\n"), ("templates/p.yaml", "x: 1\n")):
        with open(os.path.join(chart, name), "w") as f:
            f.write(text)
    fake = os.path.join(top, "helm")

    def use(body):
        with open(fake, "w") as f:
            f.write("#!/bin/sh\n" + body)
        os.chmod(fake, 0o700)
        with open(fake, "rb") as f:
            os.environ.update(VORWATCH_HELM=fake, VORWATCH_HELM_SHA256=hashlib.sha256(f.read()).hexdigest())

    use("echo '---'\necho '# Source: c/templates/p.yaml'\necho 'kind: Pod'\necho '---'\necho '# Source: c/../../etc/passwd'\necho 'a: 1'\n")
    got = t.helm_render(chart)
    assert sorted(got) == ["Chart.yaml", "templates/p.yaml"] and "kind: Pod" in got["templates/p.yaml"], got
    # no network: only the loopback device exists inside
    use("echo '# Source: c/templates/p.yaml'\nwhile read -r line; do echo \"$line\"; done < /proc/net/dev\n")
    seen = [x.split(":")[0].strip() for x in t.helm_render(chart)["templates/p.yaml"].split("\n") if ":" in x and "|" not in x and "#" not in x]
    assert seen == ["lo"], seen
    use('echo "# Source: c/templates/p.yaml"\necho "home=$HOME secret=$VW_TEST_SECRET"\n')
    os.environ["VW_TEST_SECRET"] = "made-up"
    assert "secret=made-up" not in t.helm_render(chart)["templates/p.yaml"]
    os.environ["VORWATCH_HELM_SHA256"] = "0" * 64
    assert "does not match" in why(chart)
    os.environ["VORWATCH_HELM_SHA256"] = ""
    assert "not set" in why(chart)
    os.environ["VORWATCH_HELM"] = "helm"
    assert "full path" in why(chart)
    t.HELM_SECONDS = 2
    use("while :; do :; done\n")
    assert why(chart), "a loop must end"
    use("while :; do echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; done\n")
    t.HELM_OUTPUT = 100000
    assert why(chart), "endless output must end"
    use("echo ok\n")
    os.symlink("/etc/passwd", os.path.join(chart, "templates", "link"))
    assert "link" in why(chart)
    os.remove(os.path.join(chart, "templates", "link"))
    open(os.path.join(chart, "sub.tgz"), "w").close()
    assert "archive" in why(chart)
    os.remove(os.path.join(chart, "sub.tgz"))
    os.mkfifo(os.path.join(chart, "pipe"))
    assert "plain file" in why(chart)
print("ok  helmrender")
