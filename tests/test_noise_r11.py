"""Round 11 noise fixes found on miniflux (Makefile test database URL, dev container and CI service passwords).
Each false alarm is checked gone from the default tier, and the dangerous twin next to it is checked kept.
Planted values are built here from pieces; none is real."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
sys.path.insert(0, BIN)
failed = []
V = "k9Tq" + "2mZp" + "7Lw4" + "Xc8r"


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(m)
    return m


def report(name, ok, detail=""):
    print("%s  %s%s" % ("ok  " if ok else "FAIL", name, "" if ok else "  " + str(detail)))
    if not ok:
        failed.append(name)


vwp, s2, conf, ci = load("vorwatch-pcommon"), load("vorwatch-secrets2"), load("vorwatch-confscan"), load("vorwatch-ci")
pg = "postgres://"

# 1. a URL to this machine with the user name, or a stock password, as the password
report("local test database URL", vwp.local_default_url("DB_URL := %spostgres:postgres@localhost/t?sslmode=disable" % pg))
report("loopback address with port", vwp.local_default_url("x = '%sapp:test123@127.0.0.1:5432/t'" % pg))
report("same password on a remote host kept", not vwp.local_default_url("DB_URL := %spostgres:postgres@db.prod.corp.net/t" % pg))
report("look-alike host kept", not vwp.local_default_url("u = %spostgres:postgres@localhost.attacker.net/t" % pg))
report("real password on localhost kept", not vwp.local_default_url("DB_URL := %spostgres:%s@localhost/t" % (pg, V)))
report("second URL on the line kept", not vwp.local_default_url("a=%spostgres:postgres@localhost/t b=%sapp:%s@db.corp.net/t" % (pg, pg, V)))

# 2. stock passwords
report("name echo is stock", vwp.stock_password("POSTGRES_PASSWORD", "postgres"))
report("test123 is stock", vwp.stock_password("ADMIN_PASSWORD", "test123"))
report("written password not stock", not vwp.stock_password("POSTGRES_PASSWORD", V))
report("word inside a value not stock", not vwp.stock_password("POSTGRES_PASSWORD", "postgres" + "Pr0d-77"))

# 3. compose: a stock password is its own LOW rule in a dev container, MEDIUM elsewhere; a written secret stays c-secret
keys = lambda t: [k for k, _ in conf.compose(t)]
report("dev container stock password", "c-default-pw" in keys("services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: postgres\n")
       and "c-secret" not in keys("services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: postgres\n"))
report("list form stock password", "c-default-pw" in keys("services:\n  a:\n    environment:\n      - ADMIN_PASSWORD=test123\n"))
report("written secret still c-secret", "c-secret" in keys("services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: %s\n" % V))
report("dev path judged below the root", conf.dev_only("/w/tests/app/.devcontainer/docker-compose.yml", "/w/tests/app")
       and not conf.dev_only("/w/tests/app/docker-compose.yml", "/w/tests/app"))
report("dev compose names", conf.dev_only("/r/docker-compose.dev.yml", "/r") and conf.dev_only("/r/compose-test.yaml", "/r")
       and not conf.dev_only("/r/compose.yml", "/r"))
r = conf.R["c-default-pw"]
report("stock password MEDIUM outside dev setups", r[0] == "MEDIUM")

# 4. secrets2: a stock value is never scored into the default tier; a written one still is found
firm = set()
hits = s2.find(".github/workflows/tests.yml", "        env:\n          POSTGRES_PASSWORD: postgres\n", firm)
report("CI service password not firm", not firm, (hits, firm))
firm = set()
hits = s2.find(".github/workflows/tests.yml", "        env:\n          POSTGRES_PASSWORD: %s\n" % V, firm)
report("written CI password still found", bool(hits), hits)

# 5. end to end through vorwatch ci's repository secret pass
with tempfile.TemporaryDirectory() as d:
    with open(os.path.join(d, "Makefile"), "w") as f:
        f.write("DB_URL := %spostgres:postgres@localhost/t?sslmode=disable\n" % pg)
    with open(os.path.join(d, "deploy.mk"), "w") as f:
        f.write("DB_URL := %spostgres:postgres@db.prod.corp.net/t\n" % pg)
    with open(os.path.join(d, "prod.mk"), "w") as f:
        f.write("DB_URL := %sapp:%s@localhost/t\n" % (pg, V))
    out, err = ci.repo_secrets(d, os.path.join(d, "out"))
    rows = [r.split("\t") for r in out.splitlines() if r.startswith("FIND")]
    sev = {os.path.basename(r[3].rsplit(":", 1)[0]): (r[2], r[-1]) for r in rows if "URL" in r[4]}
    report("Makefile local test URL is LOW extra", sev.get("Makefile", ("", ""))[0] == "LOW" and any("extra tier" in c for c in rows[[os.path.basename(r[3].rsplit(":", 1)[0]) for r in rows].index("Makefile")]), rows)
    report("remote default URL stays HIGH", sev.get("deploy.mk", ("",))[0] == "HIGH", sev)
    report("local real password stays HIGH", sev.get("prod.mk", ("",))[0] == "HIGH", sev)

print("%d failed" % len(failed))
sys.exit(1 if failed else 0)
