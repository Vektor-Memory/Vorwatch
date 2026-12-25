"""Made-up data only, generated at run time. python -I test_dataclass.py"""
import gzip, os, random, sqlite3, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "..", "bin", "vorwatch-dataclass")
R = random.Random(7)


def luhn_number(prefix, length):
    body = prefix + "".join(str(R.randrange(10)) for _ in range(length - len(prefix) - 1))
    for check in "0123456789":
        d = [int(c) for c in body + check]
        if sum(x if i % 2 == 0 else (x * 2 - 9 if x > 4 else x * 2) for i, x in enumerate(reversed(d))) % 10 == 0:
            return body + check


mails = ["person%d.%d@mailhost-%d.com" % (i, R.randrange(999), i) for i in range(12)]
cards = [luhn_number("4539", 16), luhn_number("52", 16), luhn_number("37", 15)]
bcrypt = ["$2b$12$" + "".join(R.choice("abcdefghijklmnopqrstuvwxyzABCDEF0123456789") for _ in range(53)) for _ in range(4)]
secrets = mails + cards + bcrypt + ["123-45-6789", "876 543 210", "GB82 WEST 1234 5698 7654 32"]

POSITIVE = {
    "dump.sql": ("INSERT INTO users (email,dob,phone) VALUES\n" + "".join("('%s','1990-01-01','x'),\n" % m for m in mails), {"email addresses", "birth dates", "phone numbers"}),
    "public/export.csv": ("name,card\n" + "".join("a,%s\n" % c for c in cards), {"payment card numbers"}),
    "spaced.log": ("paid with %s ok\n" % " ".join(cards[0][i:i + 4] for i in range(0, 16, 4)), {"payment card numbers"}),
    "access.log.2": ("".join("GET /?e=%s 200\n" % m for m in mails), {"email addresses"}),
    "users.json": ("".join('{"pw":"%s"}\n' % h for h in bcrypt), {"password hashes"}),
    "hr.txt": ("SSN: 123-45-6789\n", {"social security"}),
    "tax.csv": ("tfn,876 543 210\n", {"tax file"}),
    "pay.csv": ("".join("iban,%s\n" % i for i in ("GB82 WEST 1234 5698 7654 32", "DE89 3704 0044 0532 0130 00", "FR14 2004 1010 0505 0001 3M02 606")), {"IBAN"}),
}
NEGATIVE = {
    "readme.txt": "mail support@company.com or user@example.com, card 4111 1111 1111 1111\n",
    "ids.log": "".join("order %d ts 1700000000000000\n" % (4539000000000000 + i) for i in range(500)),
    "build.log": "hash 3f4539578763621486aa uuid 550e8400-e29b-41d4-a716-446655440000 v1.4539578763621486\n",
    "schema.sql": "CREATE TABLE u (email text, dob date, phone text);\n",
    "page.html": "".join("<a href=mailto:%s>x</a>\n" % m for m in mails),
    "part.log": "ref 123-45-6789\n",
    "few.log": "".join("login %s\n" % m for m in mails[:3]),
}


def run(*args):
    p = subprocess.run([sys.executable, "-I", TOOL] + list(args), capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


root = tempfile.mkdtemp(prefix="vw-data-")
for name, text in [(k, v[0]) for k, v in POSITIVE.items()] + list(NEGATIVE.items()):
    path = os.path.join(root, *name.split("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "w").write(text)
with gzip.open(os.path.join(root, "old.sql.gz"), "wt") as f:
    f.write(POSITIVE["dump.sql"][0])
db = sqlite3.connect(os.path.join(root, "app.db"))
db.execute("create table u (e text)")
db.executemany("insert into u values (?)", [(m,) for m in mails])
db.commit()
db.close()
open(os.path.join(root, mails[0] + ".csv"), "w").write("\n".join(mails))
expected = dict({k: v[1] for k, v in POSITIVE.items()}, **{"old.sql.gz": {"email addresses"}, "app.db": {"email addresses"}, "[email].csv": {"email addresses"}})

code, out = run(root)
got = {}
for row in out.splitlines():
    f = row.split("\t")
    if f[0] == "FIND":
        got.setdefault(os.path.relpath(f[3], root).replace("\\", "/"), []).append((f[4], f[2]))
tp = sum(any(k in what for what, _ in got.get(name, [])) for name, ks in expected.items() for k in ks)
total = sum(len(v) for v in expected.values())
false = [n for n in got if n not in expected]
leaked = [s for s in secrets if s in out or s.replace(" ", "") in out]
print("expected kinds found %d/%d, false-alarm files %d/%d, values printed %d" % (tp, total, len(false), len(NEGATIVE), len(leaked)))
assert code == 1 and tp == total and not false and not leaked, (code, false, got, out if not leaked else "leak")
assert all(sev == "HIGH" for _, sev in got["public/export.csv"])

assert run(os.path.join(root, "readme.txt"))[0] == 0
assert run(os.path.join(root, "nothing-here"))[0] == 2
open(os.path.join(root, "broken.sql.gz"), "wb").write(b"not gzip")
code, out = run(os.path.join(root, "broken.sql.gz"))
assert code == 2 and "not read" in out, out

big = os.path.join(root, "big.log")
with open(big, "w") as f:
    for i in range(400000):
        f.write('10.0.0.1 - - [23/Dec/2026:10:00:00] "GET /item/%d HTTP/1.1" 200 %d\n' % (i, i * 7))
start = time.time()
run(big)
print("speed: %.0f MB of access log in %.1f s" % (os.path.getsize(big) / 1e6, time.time() - start))
os.remove(big)
print("dataclass: ok")


# more identifiers: every number below is built here from random digits and its own check rule
import importlib.machinery, importlib.util
sys.dont_write_bytecode = True
_l = importlib.machinery.SourceFileLoader("dc", TOOL)
dc = importlib.util.module_from_spec(importlib.util.spec_from_loader("dc", _l))
_l.exec_module(dc)


def built(make, ok, count=6):
    out = set()
    while len(out) < count:
        v = make()
        if ok(v):
            out.add(v)
    return sorted(out)


def digits(n):
    return "".join(R.choice("0123456789") for _ in range(n))


def letters(n):
    return "".join(R.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(n))


IDS = {
    "UK NHS": ("nhs_number", built(lambda: digits(10), dc.nhs)),
    "Dutch": ("bsn", built(lambda: digits(9), dc.bsn)),
    "Spanish": ("dni", built(lambda: digits(8) + R.choice("TRWAGMYFPDXBNJZSQVHLCKE"), dc.dni)),
    "Italian": ("code", built(lambda: letters(6) + digits(2) + "C" + digits(2) + letters(1) + digits(3) + letters(1), dc.codice_fiscale)),
    "CPF": ("tax", built(lambda: "%s.%s.%s-%s" % (digits(3), digits(3), digits(3), digits(2)), dc.cpf)),
    "PESEL": ("pesel", built(lambda: digits(2) + "05" + "14" + digits(5), dc.pesel)),
    "Canadian": ("social_insurance", built(lambda: "4" + digits(8), lambda v: dc.luhn(v))),
    "Aadhaar": ("aadhaar", built(lambda: "5" + digits(11), dc.aadhaar)),
    "phone": ("phone", built(lambda: "+44 7%s %s" % (digits(3), digits(6)), lambda v: True)),
}
extra = tempfile.mkdtemp(prefix="vw-ids-")
for kind, (head, values) in IDS.items():
    open(os.path.join(extra, kind + ".csv"), "w").write(head + "\n" + "\n".join(values) + "\n")
code, out = run(extra)
rows = [r.split("\t") for r in out.splitlines() if r.startswith("FIND")]
for kind, (head, values) in IDS.items():
    assert any(os.path.basename(r[3]) == kind + ".csv" and (kind in r[4]) for r in rows), (kind, out)
    assert not any(v in out for v in values), kind
assert len(rows) == len(IDS), out
quiet = tempfile.mkdtemp(prefix="vw-ids-quiet-")
# numbers without the word, order numbers beside the word, reserved and short phone numbers
open(os.path.join(quiet, "orders.csv"), "w").write("order\n" + "\n".join(IDS["Dutch"][1] + IDS["UK NHS"][1]) + "\n")
open(os.path.join(quiet, "seq.csv"), "w").write("bsn,nhs\n" + "\n".join(str(100000000 + i) for i in range(300)) + "\n")
open(os.path.join(quiet, "fiction.csv"), "w").write("phone\n" + "".join("+1 202 555 01%02d\n" % i for i in range(9)) + "2026-12-23T10:00:00+00:00\n")
code, out = run(quiet)
assert code == 0, out
assert dc.iban("GB82WEST12345698765432") and dc.safe_name(IDS["Italian"][1][0] + "-x.csv").startswith("[number]")
print("dataclass identifiers: ok")


# more data types, each built from random digits and its own check rule
def pick(alphabet):
    return R.choice(alphabet)


def made(make, ok, count=6):
    return built(make, ok, count)


def closed(body, alphabet, ok):
    for tail in alphabet:
        if ok(body + tail):
            return body + tail
    return ""


def mrz_line():
    def check(part):
        return str(sum((0 if c == "<" else int(c, 36)) * (7, 3, 1)[i % 3] for i, c in enumerate(part)) % 10)
    number, born, expires = letters(2) + digits(7), "800214", "310930"
    return number + check(number) + "UTO" + born + check(born) + "F" + expires + check(expires) + "<" * 16


D = "0123456789"
MORE = {
    "Finnish": ("id", lambda: closed("140280-" + digits(3), D + "ABCDEFHJKLMNPRSTUVWXY", dc.hetu)),
    "Chinese": ("id", lambda: closed("11010119800214" + digits(3), D + "X", dc.china_id)),
    "Mexican": ("id", lambda: closed(letters(4) + "800214" + "H" + letters(5) + "0", D, dc.curp)),
    "passport": ("mrz", mrz_line),
    "French": ("nir", lambda: (lambda b: b + "%02d" % (97 - int(b) % 97))("18002" + digits(8))),
    "Swedish": ("personnummer", lambda: closed("800214-" + digits(3), D, dc.personnummer)),
    "German": ("steuer_id", lambda: closed("12" + digits(8), D, dc.steuer_id)),
    "Belgian": ("rijksregister", lambda: (lambda b: b + "%02d" % (97 - int(b) % 97))("800214" + digits(3))),
    "Norwegian": ("fnr", lambda: closed(closed("140280" + digits(3), D, lambda v: (11 - dc._weighted(v, (3, 7, 6, 1, 8, 9, 4, 5, 2)) % 11) % 11 == int(v[9])) or "0", D,
                                        lambda v: len(v) == 11 and dc.norwegian(v))),
    "Singapore": ("nric", lambda: closed("S" + digits(7), "ABCDEFGHIJKLMNOPQRSTUVWXYZ", dc.nric)),
    "Turkish": ("tckn", lambda: closed(closed("1" + digits(8), D, lambda v: (sum(map(int, v[0:9:2])) * 7 - sum(map(int, v[1:8:2]))) % 10 == int(v[9])), D, dc.turkish)),
    "Medicare": ("medicare", lambda: (lambda b: b + str(dc._weighted(b, (1, 3, 7, 9, 1, 3, 7, 9)) % 10) + "1")("2" + digits(7))),
    "Chilean": ("rut", lambda: closed("12." + digits(3) + "." + digits(3) + "-", D + "K", dc.rut)),
    "ITIN": ("itin", lambda: "9%s-70-%s" % (digits(2), digits(4))),
}
more, wrong = tempfile.mkdtemp(prefix="vw-more-"), tempfile.mkdtemp(prefix="vw-wrong-")
values = {}
for kind, (head, make) in MORE.items():
    values[kind] = built(make, bool)
    open(os.path.join(more, kind + ".csv"), "w").write(head + "\n" + "\n".join(values[kind]) + "\n")
    if kind != "ITIN":   # no check digit: the word is all there is
        # one digit changed in the last check position: must stay quiet
        bad = []
        for v in values[kind]:
            at = {"passport": 9, "Medicare": 8, "Chilean": len(v) - 1}.get(kind, len(v) - 1)
            if kind == "passport":
                bad.append(v[:at] + str((int(v[at]) + 1) % 10) + v[at + 1:])
            else:
                bad.append(v[:at] + next(c for c in (D if v[at] in D else "ABCDEFGHIJKLMNOPQRSTUVWXYZ") if c != v[at]) + v[at + 1:])
        open(os.path.join(wrong, kind + ".csv"), "w").write(head + "\n" + "\n".join(bad) + "\n")
code, out = run(more)
rows = [r.split("\t") for r in out.splitlines() if r.startswith("FIND")]
for kind in MORE:
    assert any(os.path.basename(r[3]) == kind + ".csv" and kind in r[4] for r in rows), (kind, out.count("FIND"), kind)
    assert not any(v in out for v in values[kind]), kind
code, out = run(wrong)
assert code == 0, out

# card numbers: repeated, and followed by another number on the same line
again = tempfile.mkdtemp(prefix="vw-again-")
one = luhn_number("4539", 16)
grouped = " ".join(one[i:i + 4] for i in range(0, 16, 4))
CARDS = {"repeat": (one + "\n") * 40, "status": one + " 200\n", "expiry": grouped + " 12 27\n",
         "line": " ".join([grouped] * 3) + "\n"}
for name, text in CARDS.items():
    open(os.path.join(again, name + ".log"), "w").write(text)
code, out = run(again)
rows = [r for r in out.splitlines() if r.startswith("FIND") and "payment card" in r]
assert len(rows) == len(CARDS) and one not in out and grouped not in out, out
print("dataclass more types: ok")
