#!/usr/bin/env python3
"""Round 27: regressions found in the round 25-26 micro-fixes. Synthetic data only."""
import importlib.machinery, importlib.util, os, subprocess, sys, tempfile

BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")


def load(name):
    l = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(l.name, l))
    l.exec_module(m)
    return m


rules, cloud = load("vorwatch-coderules-more"), load("vorwatch-cloud")
# a Properties called yaml in one method must not hide a real SnakeYAML parser of that name in another
java = ('void a() { Properties yaml = new Properties(); }\nvoid b(HttpServletRequest request) { Yaml yaml = new Yaml();\n'
        ' String s = request.getParameter("a");\n yaml.load(s); }\n')
assert ("unsafe-load", 4) in rules.scan_text(java, "java")
# a view name taken from a list, or a parameter in a forwarded query, is not a chosen template
view = '@Controller\nclass A {\n @GetMapping("/a") public String a(@RequestParam String p) {\n  %s } }\n'
for safe in ('p = PAGES.getOrDefault(p, "home");\n  return p;', 'p = "home";\n  return p;', 'return "forward:/x?q=" + p;'):
    assert not rules.scan_text(view % safe, "java"), safe
for bad in ("return p;", "p = p.trim();\n  return p;", 'return "forward:" + p;'):
    assert rules.scan_text(view % bad, "java"), bad
# a YAML block mark is also a shell redirect
for plain in ("pass: > /dev/null", "password: > ${HOME}"):
    assert cloud.redact_more(plain) == plain, plain
assert "hunter2x" not in cloud.redact_more("password_name: | hunter2x")

# a file name that is not UTF-8 must not end the CI job with a crash
with tempfile.TemporaryDirectory() as d:
    def git(*a):
        subprocess.run(["git", "-C", d, "-c", "user.email=a@b", "-c", "user.name=a"] + list(a), check=True, capture_output=True)
    git("init", "-q")
    git("commit", "-qm", "1", "--allow-empty")
    try:
        with open(os.path.join(os.fsencode(d), b"s\xfe.py"), "w") as f:
            f.write('TOKEN = "ghp_%s"\n' % "abcdefghijklmnopqrstuvwxyz0123456789")
    except (OSError, UnicodeError):
        print("ok (this file system takes no such name)")
        sys.exit(0)
    git("add", "-A")
    git("commit", "-qm", "2")
    r = subprocess.run([sys.executable, os.path.join(BIN, "vorwatch-ci"), d, "--since", "HEAD~1", "--out", os.path.join(d, "out")],
                       capture_output=True, env=dict(os.environ, VORWATCH_OFFLINE="1"), timeout=600)
    assert r.returncode == 1 and b"Traceback" not in r.stderr, (r.returncode, r.stderr[-600:])
    assert b"abcdefghijklmnopqrstuvwxyz0123456789" not in r.stdout
print("ok")
