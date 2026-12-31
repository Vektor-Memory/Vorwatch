# Is it being hit? Findings and your own web logs (optional)

Vorwatch can match code findings with your web access logs and tell you which weak routes are being probed.

- To stop such requests until the code is fixed, you can make a [block rule](BLOCK.md) yourself.
- Off until you set `VORWATCH_HIT_LOGS`, or name a log with `--log`.
- Read only and alert only: nothing is blocked, changed or repaired.
- Nothing leaves the machine. Queries, addresses and names from the log are never printed, only counts, dates and status codes.
- Tested on made-up apps and planted logs. Run by hand once on a live internet server (2026-12-30): its real nginx logs were read, and the
  probe found had been written into a separate test log.

**A probe is not a breach.** It means someone sent a request that looks like an attack on that kind of weakness.
**No probe is not a clean bill.** Rewritten or proxied paths may not match, and most logs do not hold request bodies.

## Set up

In `vorwatch.conf`:

```bash
VORWATCH_HIT_LOGS=auto     # logs named in the nginx configuration, and the usual nginx, Apache and Caddy places
VORWATCH_HIT_DAYS=7
```

Or list files: `VORWATCH_HIT_LOGS="/var/log/nginx/access.log /var/log/caddy/access.log"`. Rotated and `.gz` copies next to
them are read too. `vorwatch posture` and the daily part of `vorwatch check` then include it. To run it alone:

```
vorwatch hits [--log FILE]... [--days N] [FINDINGS]
vorwatch-routes FOLDER       the route table it reads from one application
```

With no `FINDINGS` file it uses the latest application scan. Findings you set aside are left out. To turn it off, empty `VORWATCH_HIT_LOGS`.

## What you get

- A finding whose route was probed is listed as `hits`, one severity step higher (HIGH stays HIGH), with how often in
  how many days, from how many addresses, the last day, and the answers your server gave. Extra-tier findings stay there.
- Only text that fits the weakness counts: SQL in a query for a database finding, `../` for a file finding, and so on.
  Ordinary requests are counted in a line of their own and raise nothing.
- One alert per finding, not one per request. HIGH ones alert; new counts do not alert again.

## What it reads

- Logs: the common and combined formats of nginx and Apache, and Caddy's JSON.
- Routes: Express, Flask, Django, Laravel, Rails, Spring, and Go (net/http, gin, echo, chi, gorilla). The source is read, never run.
- A finding in a helper function is tied to a route when the helper's name is defined once in the project and a handler
  calls it, two calls away at most. That link is by name and can be wrong.
- `/users/new` is not counted for `/users/:id`, nor `/api/users/1` for `/users/:id`.

## Limits

- An address your web server rewrites, or strips a prefix from, before it reaches the app may not match. Neither do routes built at
  run time. Routers mounted out of sight, Django REST routers, Laravel route files other than `web.php` and `api.php`, and
  Rails engines are not matched. Routes that were not understood are counted.
- Two sites that share one log and one address are counted together: the common formats do not name the site.
- Attacks in a request body or header are not seen. Shapes are patterns: some attempts are missed, and ordinary text can look like one.
- A redirect finding counts only `//host` and `/\host` values: full addresses are often ordinary there.
- One run reads at most 256 MB of log text, newest first, and stops at the time limit. It says so when something was left out.
- Behind a proxy every request can seem to come from one address.
