"""Which secrets in test, example and document files are listed as usual (ranked LOW) and which stay in the extra tier,
and two shapes: HTTP Basic sign-ins and passwords in account SQL. Every value here is made up."""
import base64, importlib.machinery, importlib.util, os, sys, tempfile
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
BASIC = base64.b64encode(("builduser:" + RAND).encode()).decode()

# Basic sign-in: only a value that decodes to user:password
assert second.find("client.py", 'h = "Basic %s"\n' % BASIC), "a Basic sign-in was missed"
for plain in (b"Aladdin:open sesame", b"admin:password", b"no colon at all here", b"user:", b"\x00\x01:\x02\x03\x04\x05"):
    assert not second.find("client.py", 'h = "Basic %s"\n' % base64.b64encode(plain).decode()), plain
assert not second.find("notes.txt", "Basic understanding of configuration\n")

# account SQL
assert second.find("setup.sql", "CREATE USER app IDENTIFIED BY '%s';\n" % RAND)
assert second.find("setup.sql", "ALTER ROLE app WITH LOGIN PASSWORD 'app_role_word';\n")
assert not second.find("setup.sql", "CREATE USER app IDENTIFIED BY '${APP_PASSWORD}';\n")


def tiers(files):
    """{relative path: {(severity, is extra)}} from both passes, as `vorwatch ci` runs them"""
    out = {}
    with tempfile.TemporaryDirectory() as top:
        for rel, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(top, rel)), exist_ok=True)
            with open(os.path.join(top, rel), "w", encoding="utf-8") as f:
                f.write(text)
        for line in ci.repo_secrets(top, os.path.join(top, "none"))[0].split("\n"):
            r = line.split("\t")
            if r[0] == "FIND":
                rel = os.path.relpath(r[3].rpartition(":")[0], top).replace("\\", "/")
                out.setdefault(rel, set()).add((r[2], len(r) > 7 and "extra" in r[7]))
        run = second.vwp.Run()
        for rel, text in files.items():
            path = os.path.join(top, rel)
            firm, shown = set(), set()
            got = second.find(path, text, firm, shown)
            known = second.first_pass(ci.vwg.load("vorwatch-appscan"), text)
            before = len(run.finds)
            second.report(run, path, rel, text, [(n, k) for n, k in got if n not in known], firm, shown=shown)
            for f in run.finds[before:]:
                out.setdefault(rel, set()).add((f[1], len(f) > 6 and "extra" in f[6]))
    return out


HEADER = "Authorization: Bearer %s\n" % (RAND * 2)
strong = 'client_secret = "%s"\n' % "Zk3vQ9pLw2Rt8YbN5mXc7HdJ1sFg4Ta6"
got = tiers({"tests/test_client.py": strong, "tests/test_header.py": HEADER,
             "tests/test_made_up.py": 'client_secret = "%s"  # fake example\n' % "Zk3vQ9pLw2Rt8YbN5mXc7HdJ1sFg4Ta6"})
# listed as usual, never above LOW: a test file must not start failing builds
assert got["tests/test_client.py"] == {("LOW", False)}, got
assert got["tests/test_header.py"] == {("LOW", False)}, got
assert all(extra for _, extra in got["tests/test_made_up.py"]), got

# a value the local score is not sure of stays in the extra tier
weak = "tests/test_weak.py"
assert second.scored_lines(weak, ['api_key = "abc-12"']).get(1, -99) < second.SAMPLE_SCORE
got = tiers({weak: 'api_key = "abc-12"\n'})
assert all(extra for _, extra in got.get(weak, ())), got
# a .md or .rst manual: only a key block that is visibly cut moves to the extra tier. Built here from made-up bytes
def pem(body, kind="RSA "):
    return "-----BEGIN %sPRIVATE " % kind + "KEY-----\n" + body + "\n-----END %sPRIVATE " % kind + "KEY-----\n"


def wrap(data):
    b = base64.b64encode(data).decode()
    return "\n".join(b[i:i + 64] for i in range(0, len(b), 64))


whole = b"\x30\x82\x02\x00" + bytes(range(256)) * 2
short_ed = b"\x30\x2e" + bytes(range(46))           # a whole ed25519 key is this small
docs = {"a.md": pem(wrap(whole)), "b.md": pem(wrap(short_ed), ""), "c.rst": pem("\n".join("   " + x for x in wrap(whole).split("\n"))),
        "d.md": pem("Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n" + wrap(bytes(range(64, 192)))),
        "e.md": pem(wrap(whole[:96]) + "\n..."), "f.rst": pem(wrap(whole[:120])), "g.txt": pem(wrap(whole[:120]))}
got = tiers(docs)
for name in ("a.md", "b.md", "c.rst", "d.md", "g.txt"):
    assert any(not extra for _, extra in got[name]), (name, got)
for name in ("e.md", "f.rst"):
    assert got[name] == {("LOW", True)}, (name, got)

# a stock word as the password for a host with no domain is a sample setting; anything else stays listed
url = lambda pw, host: "url: http://svc:" + pw + "@" + host + "/x\n"
got = tiers({"a.yaml": url("changeme", "db:5432"), "b.yaml": url("changeme", "db.corp.net"), "c.yaml": url(RAND, "db"),
             "d.yaml": url("changeme", "10.0.0.5"), "e.yaml": url("changeme", "db").rstrip() + " " + url(RAND, "db")})
assert got["a.yaml"] == {("LOW", True)}, got
for name in ("b.yaml", "c.yaml", "d.yaml", "e.yaml"):
    assert any(not extra for _, extra in got[name]), (name, got)
# what a demotion must not hide
def listed(files):
    got = tiers(files)
    for name in files:
        assert any(not extra for _, extra in got.get(name, ())), (name, got)


akia = "AKIA" + "Z7Q2M9X4K1P8R3T6"
whole_pem = pem(wrap(whole))
cut = pem(wrap(whole[:60]) + "...").replace("\n", "\\n")
listed({"diff.md": "".join("+" + x + "\n" for x in whole_pem.split("\n") if x),
        "a.env": "A=redis://:" + RAND + "@prod.corp.net B=" + url("changeme", "db"),
        "c.env": "DB=" + url("changeme", "db").strip()[5:] + ' api_key="' + RAND + '"\n',
        "h.env": url("changeme", "x#" + RAND + "@db.corp.net"),
        "k.md": '{"k":"' + cut + '","id":"' + akia + '"}\n'})

print("ok: secret tiers in test files, Basic sign-ins and account SQL")
