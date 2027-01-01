# Exposure ranking benchmark

Question: does Vorwatch rank a finding in running, reachable code above one in dormant code?

Run: `python score.py tune`, `check` or `final` (add `--json`). Scenario files come from `make_scenarios.py`.

## Method

- Each scenario is a described server: processes, open ports, nginx or Apache sites, systemd, cron, PM2, containers.
- Every item is a folder holding one HIGH finding. Truth is `exposed`, `local` or `dormant`.
- Truth was written from what the server would really do, before any run.
- The scorer builds the server as a folder tree and calls `level()` and `rank()` in `bin/vorwatch-context`.
- Pair accuracy: for two findings with different truth, the more exposed one must rank strictly higher. A tie is half.
- Severity alone, with no context, scores 0.5.

## Splits

- `tune`: may be used to improve the ranking.
- `check`: look at it to confirm a change. Do not fit to it.
- `final`: frozen (`final.sha256`). Do not tune to it. Once its misses are used to change the ranking, it is spent: write a new one.

## First run (2026-12-23, ranking code `055e4809981ceea8`, Windows)

| split | scenarios | findings | pair accuracy | exact level |
|---|---|---|---|---|
| tune | 6 | 18 | 1.000 | 18/18 |
| check | 4 | 12 | 1.000 | 12/12 |
| final | 4 | 14 | 0.844 | 10/14 |

Final misses:

- Ranked too low: an app behind nginx over a unix socket was ranked as not reachable.
- Ranked too high: a port blocked by the firewall; a folder nginx denies; an app a tunnel does not route to.

Vorwatch's ranking was not changed for this benchmark.

## Honest limits

- Synthetic and small. A few findings move the score a lot. It is not a rate for real servers.
- Not independent: the author had read the ranking code and works on the same project.
- `tune` and `check` hold common layouts. Their 1.000 says little. The harder cases are mostly in `final`, so the splits are not equally hard.
- Only the ranking is measured. Detection, the live web proof and access log search are not.
- Files stand in for `/proc` and Docker. No real server, kernel or firewall was used.
- One finding per folder, all HIGH. No other tool was compared.

Rerun 2026-12-25 (ranking code `dcd8d6e5d816862c`, Windows): the same figures and the same misses.
