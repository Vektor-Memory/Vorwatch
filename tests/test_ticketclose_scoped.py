#!/usr/bin/env python3
"""A GitHub issue for a scoped package (@scope/name) has "(at)" in its title; it must not count as gone."""
import importlib.machinery
import importlib.util
import os
import sys

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("tc", os.path.join(BIN, "vorwatch-ticketclose"))
tc = importlib.util.module_from_spec(importlib.util.spec_from_loader("tc", loader))
loader.exec_module(tc)

ROWS = ("STAT\tnpm\t3\n"
        "FIND\tnpm\t@example/demo\t1.0.0\tGHSA-aaaa-bbbb-cccc\tHIGH\t1.0.1\t/p/package-lock.json\n"
        "OK\tcomplete\n")
alert = ("LIB-VULN-WATCH: npm @example/demo 1.0.0 has GHSA-aaaa-bbbb-cccc (HIGH), fixed in 1.0.1"
         " - found in package-lock.json")
title = ("Vorwatch on repo: " + alert).replace("@", "(at)")   # as vorwatch-notify-more files it
scan = tc.Scan(ROWS)
assert scan.why is None
assert not scan.gone("repo", title, alert), "a finding still reported was called gone"
assert not scan.gone("repo", "Vorwatch on repo: " + alert, alert)   # Jira keeps the "@"
assert scan.gone("repo", title.replace("GHSA-aaaa", "GHSA-zzzz"), alert)   # a really gone one still closes
assert not scan.gone("repo", title.replace("1.0.0", "0.9.0"), alert)   # upgraded, still vulnerable
print("PASS test_ticketclose_scoped")
