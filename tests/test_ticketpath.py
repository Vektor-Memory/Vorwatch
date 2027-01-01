#!/usr/bin/env python3
"""Ticket paths are relative to the project and carry no private folders or secrets. Nothing leaves this machine."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile

sys.dont_write_bytecode = True
TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-notify-more")
loader = importlib.machinery.SourceFileLoader("nm", TOOL)
nm = importlib.util.module_from_spec(importlib.util.spec_from_loader("nm", loader))
loader.exec_module(nm)
failed = []


def check(name, got, want):
    print("%s  %s" % ("ok  " if got == want else "FAIL", name))
    if got != want:
        failed.append(name)
        print("     got  %r\n     want %r" % (got, want))


tmp = os.path.realpath(tempfile.mkdtemp(prefix="vwtp-"))
repo = os.path.join(tmp, "private-client", "shop")
os.makedirs(os.path.join(repo, ".git"))
lock = os.path.join(repo, "app", "package-lock.json")
check("repository on a server", nm.short_path(lock), "shop/app/package-lock.json")
check("from the given root", nm.short_path(lock, repo), "app/package-lock.json")
home = os.path.join(tmp, "home", "alice")
os.makedirs(os.path.join(home, ".git"))
check("home that is a repository", nm.short_path(os.path.join(home, "web", "go.mod")), "web/go.mod")
check("no repository", nm.short_path("/var/customers/acme/shop/go.mod"), "shop/go.mod")
check("file in a home", nm.short_path("/home/alice/go.mod"), "go.mod")
check("file in root's home", nm.short_path("/root/go.mod"), "go.mod")
check("home already removed", nm.short_path("app/package-lock.json"), "app/package-lock.json")
check("host name folder", nm.short_path("/var/www/example.com/go.mod"), "[redacted]/go.mod")
check("address folder", nm.short_path("/srv/10.1.2.3/go.mod"), "[redacted]/go.mod")
check("assignment folder", nm.short_path("/srv/token=abc/go.mod"), "[redacted]/go.mod")
fake = "ghp_" + "a1" * 18   # built here so the file holds no key-shaped text
check("secret folder", nm.short_path("/srv/%s/go.mod" % fake), "[redacted]/go.mod")
line = "LIB-VULN-WATCH: npm x 1.0 has GHSA-a (HIGH), fixed in 2.0 - found in "
check("alert keeps the short path", nm.clean(line + "/var/c/shop/go.mod"), line + "shop/go.mod")
check("installed package note kept", nm.clean(line + "pip (installed)"), line + "pip (installed)")
check("trivy note kept", nm.clean(line + "/var/c/shop/go.mod (found by trivy)"), line + "shop/go.mod (found by trivy)")
check("other alerts still lose paths", nm.clean("FILE-WATCH: changed /var/c/shop/go.mod"), "FILE-WATCH: changed [path]")
rows = ("FIND\tnpm\tx\t1.0\tGHSA-a\tHIGH\t2.0\t%s\t\n" % lock) + ("FIND\tnpm\ty\t1.0\tGHSA-b\tLOW\t2.0\t%s\t\n" % lock)
rows += "FIND\tPyPI\tz\t1.0\tGHSA-c\tHIGH\t2.0\tpip (installed)\t\n"
rows += "FIND\tnpm\tm\t1.0\tGHSA-d\tMODERATE\t2.0\t%s\t\n" % lock
alerts, why = nm.from_libscan(rows + "OK\tcomplete\n", repo)
check("glue: severity and path", [a for _, a in alerts], [line + "app/package-lock.json"])
check("glue: complete", why, None)
check("glue: unfinished scan said", nm.from_libscan(rows, repo)[1], "the scan did not finish")
sys.exit(1 if failed else 0)
