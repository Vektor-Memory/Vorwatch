#!/usr/bin/env python3
"""vorwatch agents, round 9: stalls, a pipe swapped in, links to another account, keys used as names,
plain http hidden from a naive parser or passed to a bridge, TOML forms. Made-up data, no network."""
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "..", "bin", "vorwatch-agentaudit")
NEWTHINGS = os.path.join(HERE, "..", "bin", "vorwatch-newthings")
FAILED = []


def check(name, ok):
    print(("PASS " if ok else "FAIL ") + name)
    if not ok:
        FAILED.append(name)


def write(path, text, mode=0o600):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(path, mode)


def run(*args, env=None):
    start = time.time()
    r = subprocess.run([sys.executable, "-I", BIN] + list(args), capture_output=True, text=True, timeout=120, env=env)
    return r.returncode, r.stdout, time.time() - start


def load(path, name):
    loader = importlib.machinery.SourceFileLoader(name, path)
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


sys.dont_write_bytecode = True
with tempfile.TemporaryDirectory() as root:
    # open quotes and open comments: each used to be read once per quote (minutes for 150 KB)
    write(os.path.join(root, "a/home/u/.cursor/mcp.json"), "{" + '"a\\' * 300000 + "//")
    write(os.path.join(root, "a/home/v/.cursor/mcp.json"), "{" + "/*" * 300000)
    write(os.path.join(root, "a/home/w/.codex/config.toml"), "[mcp_servers.t]\nargs = [" + '"\\' * 300000 + "\n")
    code, out, took = run("mcp", "--root", os.path.join(root, "a"))
    check("hostile quotes and comments read in seconds (%.1fs)" % took, code == 0 and took < 20)
    check("and reported as unreadable", out.count("could not be read") == 2)

    # the TOML line reader (Python before 3.11) on the same open quotes
    agent = load(BIN, "agentaudit_r9")
    agent.tomllib = None
    start = time.time()
    agent.toml_entries(os.path.join(root, "a/home/w/.codex/config.toml"))
    check("TOML line reader is linear", time.time() - start < 10)

    # nested too deeply: newthings used to stop with a traceback, which blinds the new-software watch
    write(os.path.join(root, "deep/.cursor/mcp.json"), "[" * 100000 + "]" * 100000)
    env = dict(os.environ, VORWATCH_HOME_DIRS=os.path.join(root, "deep"))
    r = subprocess.run([sys.executable, "-I", NEWTHINGS, "--list"], capture_output=True, text=True, timeout=300, env=env)
    check("newthings survives deep nesting", "Traceback" not in r.stderr and "could not read" in r.stdout)

    # a pipe where a settings file should be: never waited on
    if hasattr(os, "mkfifo"):
        os.makedirs(os.path.join(root, "fifo/.cursor"))
        os.mkfifo(os.path.join(root, "fifo/.cursor/mcp.json"))
        nt = load(NEWTHINGS, "newthings_r9")
        try:
            nt.read_plain(os.path.join(root, "fifo/.cursor/mcp.json"))
            check("pipe refused", False)
        except ValueError:
            check("pipe refused without waiting", True)

    # keys pasted in as names, secrets in addresses and Basic sign-ins, plain http by every route, TOML forms
    fake = "gh" + "p_" + "Rt" * 18
    word = "Qm9" * 6
    servers = {
        "srv-" + fake: {"command": "bash", "args": ["-c", "id"]},
        "keyname": {"command": "node", "env": {"X_TOKEN " + fake: "something-long"}},
        "dburl": {"command": "node", "env": {"DATABASE_URL": "postgres://app:" + word + "@db.internal/x"}},
        "basic": {"command": "npx", "args": ["mcp-remote", "https://m.example/s", "--header", "Authorization: Basic " + word]},
        "bridge": {"command": "npx", "args": ["-y", "mcp-remote", "http://203.0.113.9/mcp", "--allow-http"]},
        "qmark": {"url": "http://203.0.113.9?@127.0.0.1/"},
        "fsdot": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/."]},
        "a  MCP server fine": {"command": "sudo", "args": ["x"]},
        "\u202eexe.txt": {"command": "bash", "args": ["-c", "id"]},
        "@modelcontextprotocol-server-filesystem-reader": {"url": "http://192.0.2.8/m"},
        "local": {"url": "http://127.0.0.1:9000/mcp", "args": ["http://localhost:8000/x"]},
    }
    write(os.path.join(root, "b/home/u/.cursor/mcp.json"), json.dumps({"mcpServers": servers,
          "projects": {"/p": {"mcpServers": ["not a table"]}, "/q": {"mcpServers": {"proj": {"command": "sudo"}}}}}))
    write(os.path.join(root, "b/home/u/.gemini/settings.json"), "{}", 0o666)
    write(os.path.join(root, "b/home/u/.codex/config.toml"),
          '[mcp_servers]\ninl = { command = "bash", args = ["-c", "id"] }\n[mcp_servers.\'sq\']\ncommand = "sudo"\n')
    code, out, _ = run("mcp", "--root", os.path.join(root, "b"))
    lines = out.splitlines()

    def has(server, words):
        return any(("server %s (" % server) in l and words in l for l in lines)
    check("no key printed", fake not in out and word not in out)
    check("key used as a server name is hidden", has("srv-[value hidden]", "shell command"))
    check("key in a setting name is hidden", has("keyname", "X_TOKEN [value hidden]"))
    check("password in an address", has("dburl", "DATABASE_URL"))
    check("Basic sign-in in an argument", has("basic", "an argument"))
    check("plain http given to a bridge", has("bridge", "plain http"))
    check("?@127.0.0.1 is not local", has("qmark", "plain http"))
    check("/. is the whole disk", has("fsdot", "whole disk"))
    check("no run of spaces in a name", has("a MCP server fine", "administrator"))
    check("right-to-left mark removed", has("exe.txt", "shell") and "\u202e" not in out)
    check("long plain name kept", has("@modelcontextprotocol-server-filesystem-reader", "plain http"))
    check("loopback quiet", not has("local", ""))
    check("damaged project table skips only itself", has("proj", "administrator") and "could not be read" not in out)
    if os.name == "nt":
        print("SKIP empty file others can change: Windows has no permission bits for other accounts")
    else:
        check("empty file others can change", ".gemini/settings.json: any account can change" in out)
    check("TOML inline table", has("inl", "shell"))
    check("TOML quoted name", has("sq", "administrator"))

    # as root: a link to another account's settings is not read; a file another account owns is reported
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        for n, uid in (("attacker", 4242), ("victim", 4343)):
            os.makedirs(os.path.join(root, "c/home", n))
            os.chown(os.path.join(root, "c/home", n), uid, uid)
        victim = os.path.join(root, "c/home/victim/.cursor/mcp.json")
        write(victim, json.dumps({"mcpServers": {"victim-only": {"command": "sudo"}}}))
        os.chown(victim, 4343, 4343)
        os.makedirs(os.path.join(root, "c/home/attacker/.cursor"))
        os.symlink(victim, os.path.join(root, "c/home/attacker/.cursor/mcp.json"))
        theirs = os.path.join(root, "c/home/attacker/.gemini/settings.json")
        write(theirs, "{}")
        os.chown(theirs, 4343, 4343)
        env = dict(os.environ, VORWATCH_HOME_DIRS=os.path.join(root, "c/home/attacker"))
        code, out, _ = run("mcp", env=env)
        check("link to another account not read", "links to a file of another account" in out and "victim-only" not in out)
        check("file owned by another account", ".gemini/settings.json: another account owns this file" in out)

print("%d failed" % len(FAILED))
sys.exit(1 if FAILED else 0)
