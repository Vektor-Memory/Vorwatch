"""Less noise from test, example and document files: copied samples, Basic in a header, "example" elsewhere on a line,
the same shapes in --staged, and a cap per file. Every value here is made up or a public sample."""
import base64, contextlib, importlib.machinery, importlib.util, io, os, subprocess, sys, tempfile
sys.dont_write_bytecode = True
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(ROOT, "bin", name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


ci, second = load("vorwatch-ci"), load("vorwatch-secrets2")
os.environ["GIT_CEILING_DIRECTORIES"] = tempfile.gettempdir()
RAND = "q7Rf" + "-Lm2x9Tz4Kp"                     # put together so this file holds no finding of its own
b64 = lambda s: base64.b64encode(s.encode()).decode()
REAL = b64("builduser:" + RAND)
JWT = ".".join(("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
                "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ",
                "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"))


def report(rel, text):
    run = second.vwp.Run()
    firm, shown = set(), set()
    second.report(run, rel, rel, text, second.find(rel, text, firm, shown), firm, shown=shown)
    return run.finds


def default(rel, text):
    return [f for f in report(rel, text) if not (len(f) > 6 and "extra" in f[6])]


# the copied samples are not listed
for rel, text in (("tests/test_a.py", 'h = {"Authorization": "Basic %s"}\n' % b64("alice:wonderland")),
                  ("tests/__snapshots__/a.test.js.snap", '  "authorization": "Basic %s",\n' % b64("user:hunter2")),
                  ("docs/api.md", "Authorization: Basic %s\n" % b64("username:password")),
                  ("tests/test_b.py", 'TOKEN = "%s"\n' % JWT),
                  ("tests/test_c.js", 'const auth_token = "%s";\n' % JWT)):
    assert not default(rel, text), (rel, default(rel, text))
# a header is held to the same check as a bare value, and a real one is still listed
for text in ('h = "Basic %s"\n', "Authorization: Basic %s\n"):
    assert default("tests/test_d.py", text % REAL), text
    assert not second.find("app.py", text % b64("username:password")), text

# "example" elsewhere on the line says nothing about the value; on its own name or in a comment it does
secret = "Zk3vQ9pLw2Rt8YbN5mXc7HdJ1sFg4Ta6"
one_line = '{"title": "example", "client_secret": "%s"}\n' % secret
assert not second.made_up(one_line) and default("tests/data.json", one_line), report("tests/data.json", one_line)
assert second.made_up('{"example_secret": "%s"}' % secret)
assert second.made_up('client_secret = "%s"  # fake example' % secret)
assert second.made_up('# example: client_secret = "%s"' % secret)

# the cap, and how many were left out
got = default("tests/big.txt", ("Authorization: Basic %s\n" % REAL) * 200)
assert len(got) == second.MAX_LISTED and "(150 more such lines" in got[-1][3], (len(got), got[-1][3])


# --staged
def staged(files):
    with tempfile.TemporaryDirectory() as top:
        git = lambda *a: subprocess.run(["git", "-C", top] + list(a), check=True, capture_output=True)
        git("init", "-q")
        for rel, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(top, rel)), exist_ok=True)
            with open(os.path.join(top, rel), "w", encoding="utf-8") as f:
                f.write(text)
        git("add", ".")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = ci.staged(top)
        return code, out.getvalue()


code, out = staged({"client.py": 'h = "Basic %s"\n' % REAL, "setup.sql": "CREATE USER app IDENTIFIED BY '%s';\n" % RAND})
assert code == 1 and "client.py:1" in out and "setup.sql:1" in out and RAND not in out and REAL not in out, out
assert staged({"tests/a.py": 'h = "Basic %s"\n' % b64("alice:wonderland"), "b.sql": "CREATE USER a IDENTIFIED BY '${PW}';\n"})[0] == 0
print("ok: r32 c")
