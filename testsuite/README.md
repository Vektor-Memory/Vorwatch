# Server-check test suite

Planted server problems, safe "clean" twins, an answer sheet (`cases.json`) and a scorer. Any tool can be run against it.

    python3 run.py --tool DIR --setup CMD --baseline CMD --scan CMD [--distro ubuntu]
    python3 score.py DISTRO planted.txt clean.txt          # score output you collected yourself
    python3 tools/vorwatch.py [--addons] [--distro NAME]   # Vorwatch from this checkout

Needs Docker. `run.py` starts `vw-suite-<distro>-planted` and `-clean`, installs a few distribution packages,
plants the cases (some before the baseline, some after), runs your tool and stops the containers.

Scoring: **found** = one output line of the planted container matches all the case's patterns.
**False alarm** = one line of the clean container does. Turn JSON output into one finding per line.

## Limits

- 19 cases, written by the Vorwatch authors. It is small and it is not independent.
- A match shows the tool mentioned the right thing, not that its wording or severity was right. Read the lines.
- For `new-setuid`, `new-listener` and `program-from-tmp`, a tool that reports every change is counted as a false alarm.
- Three cases have no same-place twin (`new-account`, `new-cron-download`, `new-profile-shell`), so they cannot raise one.
- Add-on example checks were written alongside the cases; report them separately from the default run.

## Vorwatch results

Ubuntu 24.04, default settings, offline: **found 17 of 19, 5 false alarms** (one run).

- Missed: `account-md5-hash`, `package-file-changed`. `private-key-readable` counts as missed: it says a key is stored, not that others can read it.
- False alarms: `.env.example` reported as an environment file; empty `ld.so.preload` as a changed start-up file;
  new non-setuid program; new loopback-only listener; new program in `/usr/local/bin`.

The scorer and two patterns were tightened after the first run (it had counted a loader error line and an unrelated
key line), then the saved output was scored again. Debian, Alpine, Rocky and the add-on run have **not** been run.
