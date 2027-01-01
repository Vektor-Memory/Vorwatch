#!/usr/bin/env python3
"""round 49: a hostile Tracee command line must not stall the check, the MCP server must say what was never
checked, and a cookie without "=" is all value, so it is not printed. Made-up data only."""
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def test_tracee_hostile_arguments():
    tracee = load("vorwatch-tracee")
    start = time.monotonic()
    tracee.scrub("--pass" * 700, 4000)
    assert time.monotonic() - start < 10, "masking one command line took too long"
    for flag in ("--password ", "--db-pass=", "x--client-secret ", "-token ", "--password -- "):
        assert "hunter9value" not in tracee.scrub("tool " + flag + "hunter9value"), flag
    event = {"name": "sig", "threat": {"severity": "HIGH"}, "data": [{"name": "argv", "str_array": {"value": ["a", "b"]}}]}
    found = tracee.parse([json.dumps(event).encode()] * 3)[0]
    assert [d["count"] for d in found.values()] == [3]


def test_mcp_says_what_was_not_checked():
    with tempfile.TemporaryDirectory() as d:
        for name, text in (("app-raw.txt", "OK\tself-test\n"), ("vuln-cache.txt", ""),
                           ("vuln-error-state.txt", "the package query failed\n"),
                           ("libs-error-state.txt", "the library query failed\n")):
            with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                f.write(text)
        calls = [{"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}}] + [
            {"jsonrpc": "2.0", "id": n, "method": "tools/call", "params": {"name": name, "arguments": {}}}
            for n, name in enumerate(("list_findings", "evidence_report"), 1)]
        out = subprocess.run([sys.executable, "-I", os.path.join(BIN, "vorwatch-mcp"), "--data", d], capture_output=True,
                             input="".join(json.dumps(c) + "\n" for c in calls), encoding="utf-8", timeout=120).stdout
        listed, report = (json.loads(line)["result"]["content"][0]["text"] for line in out.split("\n")[1:3])
        answer = json.loads(listed.split("\n\n", 1)[1])
        assert answer["incomplete"] is True, answer
        for said in ("the package query failed", "the library query failed"):
            assert said in listed and said in report, said


def test_cookie_without_name_is_not_printed():
    web = load("vorwatch-webprobe")
    rows = list(web.judge([("Set-Cookie", "Zm9vbWFkZXVwdmFsdWU; Path=/")], True))
    assert any("cookie (unnamed)" in r[1] for r in rows)
    assert not any("Zm9vbWFk" in r[1] for r in rows), rows


if __name__ == "__main__":
    for name, test in list(globals().items()):
        if name.startswith("test_"):
            test()
    print("test_r49_help: passed")
