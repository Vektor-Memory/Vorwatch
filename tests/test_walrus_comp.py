#!/usr/bin/env python3
"""a walrus inside a comprehension leaks its name to the enclosing scope: the risky twin is reported, the constant twin stays quiet"""
import importlib.machinery, importlib.util, os, sys

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
sys.dont_write_bytecode = True
loader = importlib.machinery.SourceFileLoader("coderules", os.path.join(BIN, "vorwatch-coderules"))
py = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
sys.modules[loader.name] = py
loader.exec_module(py)

H = "from flask import request\nimport os\n"


def python(text):
    return {r for r, _, _ in py.check_file("a.py", text)}


assert "injection" in python(H + "def f():\n    ys = [(c := request.args['x']) for _ in range(1)]\n    os.system(c)\n")
assert "injection" not in python(H + "def f():\n    ys = [(c := 'ls') for _ in range(1)]\n    os.system(c)\n")
assert "injection" not in python(H + "def f():\n    ys = [request.args['x'] for _ in range(1)]\n    os.system('ls')\n")
print("walrus comprehension tests passed")
