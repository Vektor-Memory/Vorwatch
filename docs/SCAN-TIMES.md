# Scan times

One server: Ubuntu 26.04, made-up application folder, library folders as found, caches warm.
`check --now`, timed with shell tracing on, so shell loops read slower than they are.

| Date | Code | What | Time (ms) |
|---|---|---|---|
| 2026-12-30 | a8af0e4 | full check | not finished after 270,000 in the CVE history step |
| 2026-12-30 | a8af0e4 + history fix | full check | 77,077 |
| 2026-12-30 | a8af0e4 + history fix | `cloud domain`, one domain | 1,090 |
| 2026-12-30 | plus log and crawler speed-ups | full check | 62,273 |

Speed-ups, same server, same output:

| Step | Before (ms) | After (ms) |
|---|---|---|
| host audit: logs (timed alone) | 7,630 | 2,231 |
| host audit: sign-ins (timed alone) | 5,417 | 3,690 |

Slowest steps in the 77,077 ms run (before the speed-ups). Package integrity and file permissions read
every file, so they were left as they are; both run once a day.

| Step | Time (ms) |
|---|---|
| package integrity | 9,889 |
| host audit: logs | 8,095 |
| user-agent rotation (shell loop, one `grep` per log line; since rewritten, not yet timed again) | about 6,100 |
| host audit: sign-ins | 5,367 |
| file permissions | 4,550 |
| library scan | 3,613 |
| logins | 2,406 |
| secrets | 2,193 |

## 2026-12-31, more speed-ups (base 0f4ec54)

WSL Ubuntu 24.04, 12 processors, made-up data: a 400,000-line sign-in log, 20 small applications (1,220 files), and this
machine's own packages and files. Each step timed alone, twice, no shell tracing; not comparable with the rows above.
Old and new output compared byte for byte: the same.

| Step | Before (ms) | After (ms) |
|---|---|---|
| file permissions (`find / -xdev`, 3,052 findings) | 8,251 / 8,407 | 2,774 / 2,731 |
| package integrity, check run as root (571 packages) | 3,336 / 2,420 | 1,202 / 1,187 |
| secrets (second pass) | 24,543 / 22,885 | 15,290 / 13,762 |
| host audit: logs | 1,150 / 1,164 | 1,006 / 878 |
| host audit: sign-ins | 904 / 888 | 548 / 500 |
| logins (`vorwatch logins`) | 2,068 / 1,936 | 1,438 / 1,360 |
| logins (`--watch`) | 1,985 / 2,059 | 1,484 / 1,455 |
| user-agent rotation, 3,000 lines (already rewritten; now timed) | | 63 to 69 |
| library scan, local reading only (16,000 npm packages; unchanged) | | about 600 |

Package integrity is unchanged for a check run without root. The library scan's advisory lookups need the network and were
not timed.

## Load test, 2027-01-01

A temporary container capped at 2 CPUs and 4 GB (arm64 server, Ubuntu 24.04), made-up files, single runs unless shown. Taken at commit 5ec1781; there is no record of this run in `parity/records`.

| What | Time (ms) |
|---|---|
| `check --now`, three runs | 15,853 / 12,967 / 12,128 |
| `check --now`, 1,000,000 line access log | 13,678 |
| `html` report | 5,144 |
| `ci`, 1,000 small files, two runs | 17,220 / 16,643 |
| `ci`, 10,000 small files, two runs | 155,063 / 154,727 |
| 4 / 8 / 16 `ci` runs at once, 1,000 files each | 39,461 / 82,272 / 168,156 |

No run failed and nothing was killed for memory. Peak memory of the container, file cache included: 3,429 MB.

## Secret search, 2027-01-01 (68f7f0d against 956841f)

Our production server: arm64, 4 processors, Ubuntu 26.04, real files. The second secret pass timed alone with `VORWATCH_PAR_TIMEOUT=900`, two runs each, old and new in turn.

| What | Before | After |
|---|---|---|
| Time (ms) | 158,663 / 158,626 | 43,981 / 43,908 |
| Files searched | 3,958 | 3,416 (npm's `_cacache` is left out) |
| Files searched inside archives | 4,646 | 4,646 |
| Findings (raw lines, compared by checksum) | 137 | 137, the same |

In the daily check, with its normal 60 second limit, the old code stopped after 1,263 files and 3,290 files inside archives. The new code finished: 3,417 and 4,646. A full `check --now` took 169 s (one run), and 186 s with the first half of these changes (e1115fb).
