#!/usr/bin/env python3
"""Score any server-check tool against the answer sheet (cases.json).

  score.py DISTRO PLANTED_OUTPUT CLEAN_OUTPUT [--json]

Each output is the tool's text, one finding per line (turn JSON into lines first). A case counts as found
when one line of the planted output matches all of the case's patterns, and as a false alarm when one line
of the clean output does. Nothing here is specific to one tool."""
import json
import os
import re
import sys


def cases(distro):
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "cases.json"), encoding="utf-8") as f:
        return [c for c in json.load(f)["cases"] if distro in c.get("distros", [distro])]


def hit(case, lines):
    patterns = [re.compile(p, re.I) for p in case["find"]]
    return next((ln.strip() for ln in lines if " ld.so: " not in ln and all(p.search(ln) for p in patterns)), "")


def score(distro, planted, clean):
    rows = [{"id": c["id"], "found": hit(c, planted), "false_alarm": hit(c, clean)} for c in cases(distro)]
    return {"distro": distro, "cases": len(rows), "found": sum(bool(r["found"]) for r in rows),
            "false_alarms": sum(bool(r["false_alarm"]) for r in rows), "rows": rows}


def show(s):
    print("%s: found %d of %d, false alarms %d" % (s["distro"], s["found"], s["cases"], s["false_alarms"]))
    for r in s["rows"]:
        print("  %-24s %-7s %s" % (r["id"], "found" if r["found"] else "MISSED", "FALSE ALARM" if r["false_alarm"] else ""))


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--json"]
    if len(args) != 3:
        sys.exit(__doc__)
    with open(args[1], encoding="utf-8", errors="replace") as a, open(args[2], encoding="utf-8", errors="replace") as b:
        result = score(args[0], a.read().splitlines(), b.read().splitlines())
    if "--json" in sys.argv:
        print(json.dumps(result, indent=1))
    else:
        show(result)
