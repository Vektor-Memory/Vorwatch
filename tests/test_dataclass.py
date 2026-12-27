"""Made-up data only, generated at run time. python -I test_dataclass.py"""
import gzip, hashlib, os, random, re, sqlite3, subprocess, sys, tempfile, time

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


def run_text(text, hidden=(), ext="csv"):
    """the FIND lines for one file holding this text; none of the hidden values may be in the output"""
    folder = tempfile.mkdtemp(prefix="vw-text-")
    with open(os.path.join(folder, "t." + ext), "w", encoding="utf-8") as f:
        f.write(text)
    out = run(folder)[1]
    assert not any(v in out for v in hidden), "a value was printed"
    return "\n".join(r for r in out.splitlines() if r.startswith("FIND"))


def base58(payload):
    raw = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    n, out = int.from_bytes(raw, "big"), ""
    while n:
        n, r = divmod(n, 58)
        out = dc.BASE58[r] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\x00"))) + out


# third batch. First the check rules themselves, against the example numbers the issuers' own pages and reference works print
PRINTED = (
    (dc.pps, "1234567T", "1234567FA"), (dc.portuguese, "123456789"), (dc.romanian, "1630615123457"), (dc.bulgarian, "7523169263", "7501010010"),
    (dc.czech, "710319/2745"), (dc.oib, "33392005961"), (dc.baltic, "37605030299"), (dc.swiss, "756.9217.0769.85"), (dc.austrian, "1237 010180"),
    (dc.snils, "112-233-445 95"), (dc.ukrainian, "1759013776"), (dc.korean, "971013-9019902"), (dc.japanese, "1234 5678 9018"),
    (dc.taiwanese, "A123456789"), (dc.hkid, "A123456(3)", "G123456(A)"), (dc.israeli, "039337423"), (dc.south_african, "7503305044089", "8001015009087"),
    (dc.cuil, "20-05536168-2"), (dc.ird, "49-091-850", "35901981", "49098576", "136410132"), (dc.dea, "F91234563"),
    (dc.vin, "1M8GDM9AXKP042788", "1HGCM82633A004352"), (dc.imei, "490154203237518", "356938035643809"),
    (dc.wallet, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
)
for ok, *samples in PRINTED:
    for v in samples:
        assert ok(v), (ok.__name__, v)
        at = max(i for i, c in enumerate(v) if c.isdigit())
        assert ok is dc.wallet or not ok(v[:at] + str((int(v[at]) + 1) % 10) + v[at + 1:]), (ok.__name__, "changed digit accepted")
assert not dc.wallet("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb") and not dc.wallet("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5")
assert not dc.ird("136410133") and not dc.ird("9125568")

UP = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
MB = "ACDEFGHJKMNPQRTUVWXY"
born = lambda: "%02d%02d%02d" % (R.randrange(60, 99), R.randrange(1, 13), R.randrange(1, 29))            # year month day
day_first = lambda: "%02d%02d%02d" % (R.randrange(1, 29), R.randrange(1, 13), R.randrange(60, 99))
# kind: the word, a maker of candidates (only those the tool's rule accepts are kept), the same with a wrong check
THIRD = {
    "UK National Insurance numbers": ("national_insurance", lambda: "JK" + digits(6) + pick("ABCD")),
    "UK driving licence numbers": ("driving_licence", lambda: letters(4) + "9" + digits(1) + "05" + "14" + digits(1) + letters(2) + digits(1) + letters(2)),
    "US Medicare beneficiary numbers": ("mbi", lambda: "3" + pick(MB) + pick(MB) + digits(1) + pick(MB) + pick(MB) + digits(1) + pick(MB) + pick(MB) + digits(2)),
    "US DEA prescriber numbers": ("dea_number", lambda: "B" + pick(UP) + digits(7)),
    "Irish PPS numbers": ("pps", lambda: digits(7) + pick("ABCDEFGHIJKLMNOPQRSTUVW")),
    "Portuguese tax numbers": ("contribuinte", lambda: "2" + digits(8)),
    "AMKA": ("amka", lambda: day_first() + digits(5)),
    "CNP": ("cnp", lambda: "1" + born() + digits(6)),
    "EGN": ("egn", lambda: born() + digits(4)),
    "Czech and Slovak": ("rodne_cislo", lambda: born() + "/" + digits(4)),
    "CPR": ("cpr", lambda: day_first() + "-" + digits(4)),
    "OIB": ("oib", lambda: digits(11)),
    "Estonian and Lithuanian": ("isikukood", lambda: "3" + born() + digits(4)),
    "Austrian": ("svnr", lambda: "3" + digits(3) + day_first()),
    "SNILS": ("snils", lambda: "%s-%s-%s %s" % (digits(3), digits(3), digits(3), digits(2))),
    "Ukrainian": ("rnokpp", lambda: "3" + digits(9)),
    "South Korean": ("rrn", lambda: born() + "-1" + digits(6)),
    "Japanese My Number": ("my_number", lambda: digits(12)),
    "Thai": ("thai_id", lambda: "3" + digits(12)),
    "Taiwanese": ("taiwan_id", lambda: pick(UP) + "2" + digits(8)),
    "Hong Kong": ("hkid", lambda: pick(UP) + digits(6) + "(" + digits(1) + ")"),
    "MyKad": ("mykad", lambda: born() + "-14-" + digits(4)),
    "Israeli": ("israeli_id", lambda: digits(9)),
    "South African": ("id_number", lambda: born() + digits(4) + "08" + digits(1)),
    "CUIL": ("cuil", lambda: "20-" + digits(8) + "-" + digits(1)),
    "IRD": ("ird_number", lambda: "1" + pick("01234") + digits(7)),
    "Indian tax numbers (PAN)": ("pan", lambda: letters(3) + "P" + letters(1) + digits(4) + letters(1)),
    "vehicle identification": ("vin", lambda: "1HG" + digits(5) + pick(D + "X") + "K" + pick("ABCDEFGH") + digits(6)),
    "IMEI": ("imei", lambda: "35" + digits(13)),
    "AHV": ("ahv", lambda: "756.%s.%s.%s" % (digits(4), digits(4), digits(2))),
}
NO_CHECK_DIGIT = {"UK National Insurance numbers", "US Medicare beneficiary numbers", "Indian tax numbers (PAN)"}
table = {k: (rx, ok, w) for k, rx, ok, w in dc.NATIONAL}
assert len(THIRD) == len(dc.MORE_IDS) + 1
third, unworded, broken = (tempfile.mkdtemp(prefix="vw-third-") for _ in range(3))
values = {}
for part, (head, make) in THIRD.items():
    kind, = [k for k in table if part in k]
    rx, ok, word = table[kind]
    good = values[kind] = built(make, lambda v: rx.fullmatch(v) and ok(v))
    name = str(len(values)) + ".csv"
    open(os.path.join(third, name), "w").write("ref," + head + "\n" + "".join("%d,%s\n" % (i, v) for i, v in enumerate(good)))
    if word:
        open(os.path.join(unworded, name), "w").write("ref,code\n" + "".join("%d,%s\n" % (i, v) for i, v in enumerate(good)))
    if part not in NO_CHECK_DIGIT:
        bad = built(make, lambda v: rx.fullmatch(v) and not ok(v)) if part not in ("CPR", "MyKad", "UK driving licence numbers") else []
        open(os.path.join(broken, name), "w").write("ref," + head + "\n" + "".join("%d,%s\n" % (i, v) for i, v in enumerate(bad)))
code, out = run(third)
rows = [r.split("\t") for r in out.splitlines() if r.startswith("FIND")]
for i, kind in enumerate(values, 1):
    got_kinds = [r[4] for r in rows if os.path.basename(r[3]) == "%d.csv" % i]
    assert got_kinds == ["file holds " + kind], (kind, got_kinds)
    for shown in (out, run(third, "--json")[1] if i == 1 else ""):
        assert not any(v in shown or re.sub(r"\W", "", v) in shown for v in sum(values.values(), [])), "a value was printed"
for folder, why in ((unworded, "no word"), (broken, "wrong check digit")):
    code, out = run(folder)
    assert code == 0, (why, out)
# one passing number is chance unless the word stands close to it
lone = values["Israeli identity numbers"][0]
assert "Israeli" in run_text("israeli id: %s\n" % lone)
assert not run_text("israeli id card design\n" + "x\n" * 200 + "order %s\n" % lone)

wallets = built(lambda: base58(b"\x00" + bytes(R.randrange(256) for _ in range(20))), dc.wallet)
assert "wallet addresses" in run_text("".join("payout %s\n" % w for w in wallets), wallets)
assert not run_text("".join("payout %s\n" % (w[:-1] + ("2" if w[-1] != "2" else "3")) for w in wallets))

# columns and keys: the name says what they hold, the values must look the part
FIRST, LAST = "Ada Brun Cleo Dara Egon Fia Gus Hedy".split(), "Moss Nyland O'Dell Prior Quist Rowe Salt Thorn".split()
people = [(a, b, "19%d-0%d-1%d" % (60 + i, 1 + i, i), pick(["asthma", "diabetes"]), pick(["Hindu", "Quaker"]), "X" + digits(8), "DL" + digits(9), digits(10),
           "%d Elm Street" % (10 + i), str(41000 + 7 * i), "81.%d.7.%d" % (20 + i, 30 + i), "51.%d" % (50012 + i)) for i, (a, b) in enumerate(zip(FIRST, LAST))]
HEAD = "firstName,Last Name,date_of_birth,diagnosis,religion,passport_no,driving_licence_number,bank_account_number,home_address,salary,last_login_ip,latitude".split(",")
WANT = {"names of people", "birth dates", "health data", "ethnicity, belief or orientation", "passport numbers", "driving licence numbers",
        "bank account numbers", "postal addresses", "pay and income", "IP addresses", "exact locations"}
assert WANT == {f[0] for f in dc.FIELDS}
import json
as_csv = "\n".join(";".join(r) for r in [HEAD] + people) + "\n"
as_json = json.dumps([dict(zip(HEAD, r)) for r in people])
cells = [c for r in people for c in r if len(c) > 5]
for ext, text in (("csv", as_csv), ("json", as_json), ("jsonl", as_json.replace("}, ", "}\n"))):
    out = run_text(text, cells, ext)
    assert {r.split("\t")[4][11:] for r in out.splitlines()} == WANT, (ext, out)
# each column without people beside it, and with values that are not what the name says
for at, kind in ((2, "birth"), (3, "health"), (4, "belief"), (7, "bank"), (8, "postal"), (9, "pay"), (10, "IP"), (11, "exact")):
    assert not run_text("id,%s\n" % HEAD[at] + "".join("%d,%s\n" % (i, r[at]) for i, r in enumerate(people))), kind
assert run_text("ref,first_name\n" + "".join("%d,field_%d\n" % (i, i) for i in range(9))) == ""
assert run_text(json.dumps({"form": {"first_name": "First name", "last_name": "Last name", "religion": "Religion", "passport_number": "Passport number"}}), (), "json") == ""
assert run_text("race,lap\n" + "".join("Grand Prix %d,%d\n" % (i, i) for i in range(9))) == ""
# the same rows in a database dump: columns named in the statement, by the table, or by COPY
quoted = lambda r: "(" + ",".join("'" + c.replace("'", "''") + "'" for c in r) + ")"
made_table = "CREATE TABLE `staff` (\n" + ",\n".join("  `%s` varchar(20) NOT NULL DEFAULT ''" % h for h in HEAD) + ",\n  PRIMARY KEY (`salary`)\n);\n"
rows_sql = ",\n".join(map(quoted, people))
for text in ("INSERT INTO [dbo].[staff] (%s) VALUES %s;\n" % (", ".join("[%s]" % h for h in HEAD), rows_sql),
             made_table + "INSERT INTO `staff` VALUES " + rows_sql + ";\n",
             "COPY public.staff (%s) FROM stdin;\n" % ", ".join('"%s"' % h for h in HEAD) + "\n".join("\t".join(r) for r in people) + "\n\\.\n"):
    out = run_text(text, cells, "sql")
    assert {r.split("\t")[4][11:] for r in out.splitlines()} == WANT, out
assert not run_text(made_table + "INSERT INTO other VALUES " + rows_sql + ";\n", (), "sql"), "another table's columns were used"
# crafted text must not hold up a scan
for hostile in ("INSERT INTO t (first_name) VALUES (" + "'" * 300000, "CREATE TABLE t (" + "(" * 300000, made_table + "INSERT INTO staff VALUES (" + "a(" * 150000,
                '"first_name"' * 30000, "INSERT INTO a (first_name" * 12000, "CREATE TABLE t (a " + " " * 300000):
    begun = time.time()
    dc.inspect(hostile, {})
    assert time.time() - begun < 5, hostile[:40]
print("dataclass third batch: ok")
