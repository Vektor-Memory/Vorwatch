#!/usr/bin/env python3
"""Owner-run only, NOT part of run_all.sh: vorwatch fix-pr against real GitHub repositories of your own. Claude does not run it.

Prepare THROWAWAY repositories with the same made-up vulnerable requirements.txt, and a local copy of it:
  FIXPR_LIVE_FOLDER        the local copy
  FIXPR_LIVE_PUBLIC        OWNER/NAME of a public repository
  FIXPR_LIVE_PRIVATE       OWNER/NAME of a private repository
  FIXPR_LIVE_RULED         OWNER/NAME, private, with a ruleset "Restrict creations" on vorwatch/** that you cannot bypass
Fine-grained tokens, each limited to those repositories:
  FIXPR_LIVE_TOKEN         Contents: write, Pull requests: write
  FIXPR_LIVE_TOKEN_READ    Contents: read, Pull requests: read
  FIXPR_LIVE_TOKEN_NOPR    Contents: write, Pull requests: read
A case whose settings are missing is skipped. Turn the tool on first: vorwatch cloud on fix-pr (and library-cve).

  python3 tests/live_fixpr_owner.py          shows diffs only; changes nothing
  python3 tests/live_fixpr_owner.py --open   also opens pull requests, and leaves them and their branches for you to delete
"""
import os
import re
import subprocess
import sys

TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-fixpr")
# name, repository, token, extra arguments, text expected without --open, text expected from --open (None: not opened)
CASES = (
    ("public repository is refused", "PUBLIC", "TOKEN", (), "is not private", None),
    ("public repository when allowed", "PUBLIC", "TOKEN", ("allow",), "Plan id:", "Opened pull request"),
    ("read-only token", "PRIVATE", "TOKEN_READ", (), "Plan id:", "not allowed"),
    ("token without pull request write", "PRIVATE", "TOKEN_NOPR", (), "Plan id:", "was not opened (HTTP 403"),
    ("fine-grained token", "PRIVATE", "TOKEN", (), "Plan id:", "pull request #"),
    ("branch rule", "RULED", "TOKEN", (), "Plan id:", "branch rule"),
)


def main():
    env = lambda k: os.environ.get("FIXPR_LIVE_" + k, "").strip()
    folder, failed, ran = env("FOLDER"), 0, 0
    if not folder:
        print(__doc__)
        return 2
    for name, repo_key, token_key, extra, shown, opened in CASES:
        repo, token = env(repo_key), env(token_key)
        if not repo or not token:
            print("SKIP %s" % name)
            continue
        ran += 1
        args = [sys.executable, TOOL, folder, "--host", "github", "--repo", repo] + (["--allow-public", repo] if extra else [])
        run_env = dict(os.environ, VORWATCH_FIXPR_TOKEN=token)

        def run(more=()):
            r = subprocess.run(args + list(more), env=run_env, capture_output=True, text=True, errors="replace", timeout=600)
            return r.stdout + r.stderr
        out, want = run(), shown
        plan = re.search(r"Plan id: ([0-9a-f]{16})", out)
        if "--open" in sys.argv and opened and plan and shown in out:
            out, want = run(["--open", plan.group(1)]), opened
        ok = want in out
        failed += not ok
        print("%s %s (%s)" % ("ok  " if ok else "FAIL", name, repo))
        if not ok or "--open" in sys.argv:
            print("\n".join("     " + l for l in out.replace(token, "[token]").splitlines()[-8:]))
    print("%d case(s) run, %d failed. Delete any vorwatch/fix-* branches and pull requests in the throwaway repositories." % (ran, failed))
    return 1 if failed else 0 if ran else 2


if __name__ == "__main__":
    sys.exit(main())
