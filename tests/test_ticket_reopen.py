#!/usr/bin/env python3
"""A finding that returns after Vorwatch closed its ticket gets a new one; a ticket a person closed does not."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile

sys.dont_write_bytecode = True
with tempfile.TemporaryDirectory() as d:
    os.environ["VORWATCH_DIR"] = d
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-notify-more")
    loader = importlib.machinery.SourceFileLoader("nm", path)
    nm = importlib.util.module_from_spec(importlib.util.spec_from_loader("nm", loader))
    loader.exec_module(nm)
    tracker = []                                             # [label, number]; closed ones stay findable

    def find(label):
        hits = [n for l, n in tracker if l == label]
        return hits[-1] if hits else None

    def create(label, title, text):
        tracker.append((label, str(len(tracker) + 1)))
        return tracker[-1][1]

    def send():
        return nm.tickets("github-issues", "box", [("Library x 1.0 has CVE-2026-1", "Library x 1.0 has CVE-2026-1")],
                          find, create, False)

    send()
    send()
    assert len(tracker) == 1, tracker                        # also what happens when a person closed it
    nm.closed_by_us("github-issues", "1")
    send()
    assert len(tracker) == 2, tracker
    send()
    assert len(tracker) == 2, tracker
    os.remove(nm.state_path())                               # a lost record finds the newest ticket
    send()
    assert len(tracker) == 2, tracker
print("PASS test_ticket_reopen")
