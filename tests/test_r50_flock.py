#!/usr/bin/env python3
"""A check must not depend on flock -w: BusyBox flock (Alpine) does not have it."""
import pathlib, re, sys
src = (pathlib.Path(__file__).resolve().parent.parent / "bin" / "vorwatch").read_text(encoding="utf-8")
bad = [l.strip() for l in src.splitlines() if re.match(r"\s*flock\s+(-\w+\s+)*-w\b", l)]
assert not bad, f"flock -w: {bad}"
print("test_r50_flock: passed")
