"""Markdown bold and tables, setx, a bare -p and a YAML list under password: are masked, and every written or sent
output is checked too. Fake values only."""
import os
import sys

sys.dont_write_bytecode = True
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import test_redact_outputs as o  # noqa: E402

V = "Zq7Fake" + "Val9xKp2"
W = "hunter" + "fakeword"
ONE = ["**Password:** %s", "**password**: %s", "__Token__ = `%s`", "*secret*: **%s**", "`api_key`: %s",
       "| password | %s |", "| **DB Password** | `%s` |", "setx DB_PASSWORD %s", 'setx /M API_KEY "%s"',
       "connect -h db1 -p%s", "connect '-p%s'"]
MANY = ["| user | password |\n|---|---|\n| bob | %s |\n", "| Name | API key | Role |\n| :-- | --- | --: |\n| a | `%s` | x |\n",
        "password:\n  - %s\n", "db_password:\n- '%s'\n- other\n", "password:\n  - " + W + "\n  - %s\n"]
KEEP = ["**Password policy**: 12 characters", "**Password**: required", "**Token expiry:** 3600s",
        "| password | required |", "| password | 12 characters |", "| token | 3600 |", "| password | bcrypt2 |",
        "| setting | value2 |\n|---|---|\n| password | minLength8 chars |\n", "| user | role |\n|---|---|\n| bob | Admin1234 |\n",
        "setx PATH C:\\tools2", "setx TOKEN_FILE tok3n.txt", "setx JAVA_HOME jdk17", "setx API_KEY %OTHER_KEY%",
        "gcc -pthread -pedantic x.c", "docker run -p8080:80 img", "find . -print0 -prune", "tool -pC:/Data2/Files",
        "secrets:\n  - db_password\n  - key2\n", "password:\n  - required\n  - min_length: 8\n",
        "reset_password:\n  - email\n", "users:\n  - Admin1234\n"]

m = o.load("vorwatch-cloud")
failed = [t for t in ONE + MANY for f in (m.redact_secrets, m.redact) if V in f(t % V)]
failed += [t for t in MANY if W in t and W in m.redact_secrets(t % V)]
failed += ["changed: " + t for t in KEEP if m.redact_secrets(t) != t]
print("FAIL %s" % failed if failed else "ok   markdown, setx, -p and YAML lists are masked")
o.S = [V]
o.TEXTS = [t % V for t in ONE]
bad = o.main()
sys.exit(1 if failed or bad else 0)
