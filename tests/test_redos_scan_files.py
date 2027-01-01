"""A crafted file in what is scanned must not hold a check for minutes: each of these was quadratic or worse."""
import importlib.machinery
import importlib.util
import os
import sys
import time

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
sys.path.insert(0, BIN)
failed = []


def load(name):
    loader = importlib.machinery.SourceFileLoader("t_" + name, os.path.join(BIN, "vorwatch-" + name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    sys.modules[loader.name] = module
    loader.exec_module(module)
    return module


def check(name, ok):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)


def quick(name, work, limit=3):
    start = time.perf_counter()
    work()
    took = time.perf_counter() - start
    check("%s: quick (%.2f s)" % (name, took), took < limit)


N = 40000
markup = load("markup")
quick("markup: a filter name before many blank lines", lambda: markup.SAFE.search("|purif" + "\n" * N))
check("markup: escaping still seen", all(markup.SAFE.search(t) for t in ("e($a)", "escape $a", "esc  ($a)", "e  $a")))

ignore = load("ignore")
quick("ignore: a comment with a long run of spaces", lambda: ignore.directives("# vorwatch:ignore a" + " " * 3000 + "x\n", ".py"))
got = ignore.directives("/* vorwatch:ignore[a-b] test data  */\nx\n", ".js")
check("ignore: rule and reason still read", ("a-b", "test data") in [tuple(v)[:2] for v in got.values()])
quick("ignore: one long name", lambda: ignore.ASSIGNED.search("passwd" * 7000))
check("ignore: assignments still seen", all(ignore.ASSIGNED.search(t) for t in ('password_secret = "abcdef"', 'apikeyx: "abcdef"')))

coderules = load("coderules")
quick("coderules: an unclosed call", lambda: coderules.neutral("parseFloat(" + "a," * N))
check("coderules: calls still blanked", coderules.neutral("x + parseInt(a(b) , 10) + basename(c)") == "x + 0 + 0")

malware = load("malware")
quick("malware: a workflow of blank lines", lambda: malware.USES.findall("\n" * N))
check("malware: uses still read", malware.USES.findall("  -\n\n   uses: a/b@v1\n") == [("a/b", "v1")])

cicheck = load("cicheck")
quick("cicheck: a long value", lambda: cicheck.may_hold_secret("A=" + ":" * N + "\n"))
quick("cicheck: a long hex value", lambda: cicheck.may_hold_secret("A=" + "a" * N + "!\n"))
check("cicheck: values still seen", all(cicheck.may_hold_secret("A=%s\n" % v) for v in ("x:abcdefghij0123456789AB", "0" * 40, "u://a:b@h")))
check("cicheck: plain value still passes", not cicheck.may_hold_secret("A=hello\n"))

artifactscan = load("artifactscan")
quick("artifactscan: a line of many curl words", lambda: list(artifactscan.check("shell", "curl " * N)))
check("artifactscan: download still found", any(r == "download" for r, _ in artifactscan.check("shell", "curl -L https://x/a.tgz\n")))

rbflow = load("rbflow")
quick("rbflow: a long name", lambda: rbflow._RECORD.search("a" + "i" * N))
check("rbflow: records still seen", all(rbflow._RECORD.search(t) for t in ("Admin::User.where(a).first", "@u.posts.new", "User.find(1)")))

reach = load("reach")
quick("reach: a long Go import line", lambda: reach.GO_SPEC.findall('"' + "a." * (N // 2)))
check("reach: aliases still read", reach.GO_SPEC.findall('\n a.b "x/y"\n "z"\n') == [("a.b", "x/y"), ("", "z")])

agentaudit = load("agentaudit")
quick("agentaudit: many dotted letters", lambda: agentaudit.CRED_URL.search("a." * N))
check("agentaudit: address with a password still seen", agentaudit.CRED_URL.search("x https://bob:hunter22@h/"))

deprisk = load("deprisk")
quick("deprisk: a line of many curl pipes", lambda: deprisk.SCRIPT_BAD.search("curl|" * N))
check("deprisk: piping into a shell still seen", deprisk.SCRIPT_BAD.search("curl -s u | sh"))

appscan = load("appscan")
quick("appscan: one long word in a git config", lambda: appscan.GIT_CRED.search("d" * N * 2))
check("appscan: git password still seen", appscan.GIT_CRED.search("url = https://a:b@h/r"))

userflow = load("userflow")
pattern = next(x for x in open(os.path.join(BIN, "vorwatch-userflow"), encoding="utf-8") if 'if to == "receiver"' not in x and r"\($" in x)
import re
rx = re.compile(pattern.split('re.search(r"')[1].split('", masked')[0])
quick("userflow: a long name before a call", lambda: rx.search("a" * N))
check("userflow: receivers still read", [rx.search(t).group(1) for t in ("$abc->run(", "a$b.c(", "x = obj.go(")] == ["$abc", "$b", "obj"])

ktflow = load("ktflow")
quick("ktflow: many annotation lines", lambda: list(ktflow.EXTENSION_LINE.finditer("\t@.\n" * (N // 4))))
quick("ktflow: many modifier lines", lambda: list(ktflow.EXTENSION_LINE.finditer("private\n" * (N // 8))))
check("ktflow: extension functions still found", [m.group(1) for m in ktflow.EXTENSION_LINE.finditer("@A\nprivate fun String.slug(a: Int)\n  @B(1) fun <T> List<T>.go()\n")] == ["slug", "go"])

sys.exit(1 if failed else 0)
