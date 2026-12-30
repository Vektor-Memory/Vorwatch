# Scan times

One server: Ubuntu 26.04, made-up application folder, library folders as found, caches warm.
`check --now`, timed with shell tracing on, so shell loops read slower than they are.

| Date | Code | What | Time (ms) |
|---|---|---|---|
| 2026-12-30 | 35649f2 | full check | not finished after 270,000 in the CVE history step |
| 2026-12-30 | 35649f2 + history fix | full check | 77,077 |
| 2026-12-30 | 35649f2 + history fix | `cloud domain`, one domain | 1,090 |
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
