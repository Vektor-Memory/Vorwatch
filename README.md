
# Vörwatch v0.15.1

<img width="1600" height="860" alt="vorwatch-0-12-0-log-rules-file-integrity-report-rules-v2" src="https://github.com/user-attachments/assets/c65815d8-ed75-4172-a4d4-299a31cf1991" />
<img width="1600" height="860" alt="image" src="https://github.com/user-attachments/assets/6739a033-5938-4975-af6b-768b51d09cc6" />
<img width="1600" height="860" alt="vorwatch-0-12-0-log-rules-file-integrity-report-report" src="https://github.com/user-attachments/assets/0c8d287b-6ac5-4acd-9556-2815797acac8" />


**Vör's Watch** — lightweight, dependency-free VPS anomaly detection in a single bash script.

Named for Vör, the Old Norse goddess of vigilant awareness, described in the Prose Edda as "wise and inquiring, so that nothing can be concealed from her."

Vörwatch watches a Linux server for the signs that usually show up early in a compromise — new listening ports, changed critical files, first-seen outbound connections, suspicious process trees, SSH attempts from known-bad IPs, nginx traffic patterns that look like scanning or a volumetric attack, vulnerable installed packages, rootkit/backdoor signatures, CIS-style hardening drift, and first-seen outbound DNS queries — and logs what it finds. Vulnerability findings get cross-referenced against CISA's Known Exploited Vulnerabilities catalog so you can tell historical OSV noise apart from confirmed real-world exploitation, and known-good infrastructure (your CDN's edge ranges, etc.) can be allowlisted so it stops generating first-seen-IP noise. Optionally, it can rate the reputation of your busiest visitors, annotate known crawlers, and email you when something urgent happens.

It does **not** ban, block, or auto-remediate anything. Every alert is a recommendation for you to review. That's a deliberate design choice, not a missing feature — see (#philosophy).


---

## Overview

Vörwatch is a single bash script you drop on a Linux VPS and run off cron. Every 15 minutes (configurable) it checks the box against its own known-good baseline and a handful of external signals, logs anything that looks off, and gets out of the way — no daemon, no database, no dashboard to babysit.

It covers four broad areas:

- **Host state** — file integrity (SHA-256 baseline of critical config files), listening ports, suspicious process parent/child pairings, CIS-style sshd/permission hardening drift
- **Network** — first-seen outbound connections cross-referenced against a public threat blocklist, SSH attempts from known-bad IPs, optional first-seen DNS query tracking
- **Software supply chain** — installed package versions checked against OSV.dev's vulnerability database, cross-referenced against CISA's Known Exploited Vulnerabilities catalog to separate "historical noise" from "confirmed exploited in the wild," optional rootkit/backdoor signature scanning via chkrootkit or rkhunter
- **Web traffic** — nginx request-volume and 404-scanning anomaly detection, fail2ban stats, optional AbuseIPDB reputation scoring on your busiest visitors, known-crawler annotation (Googlebot, GPTBot, ClaudeBot, etc.) so a risk score on shared cloud IP space doesn't read the same as an unknown scanner

Everything it finds lands in a flat alert log, viewable as a text or JSON report, with optional email delivery (urgent findings immediately, everything else in a scheduled digest). It never takes action on your behalf — see [Philosophy](#philosophy).

Sites behind a CDN or proxy can also configure a **trusted outbound CIDR allowlist** so first-seen-IP alerts stop firing on the CDN's own rotating edge ranges — see [Noise reduction](#noise-reduction).

## New in 0.15

### Libraries and installed software

Until now the vulnerability scan covered only system packages, and only those that already had an upgrade waiting. Most of what runs on a server is installed another way: npm and Python packages, Go and Rust programs, hand-installed runtimes, Docker images. 0.15 checks those too, and it checks itself.

- **`vorwatch libs`** scans lockfiles and installed libraries against [OSV.dev](https://osv.dev) and reports the severity and the fixed version of each advisory. Supported: npm (`package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, global packages), Python (`requirements.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, installed packages), Go (`go.mod`), Rust (`Cargo.lock`), PHP (`composer.lock`), Ruby (`Gemfile.lock`), Java (`gradle.lockfile`) and .NET (`packages.lock.json`). It searches `/home /opt /srv /var/www` by default.
- **`vorwatch software`** finds the well-known tools you have installed (about 80: web servers, databases, language runtimes, Docker, mail and DNS servers, and more), reads each version and checks it against [endoflife.date](https://endoflife.date). A release line that is out of support, or close to it, is flagged. A tool that your package manager does not own is also flagged when a newer patch exists. Docker images are checked for base-image support and age.
- **Node.js runtime check** compares your Node with the newest release in the same major line, and flags apps still running an older Node than the one on disk (upgraded but not restarted).
- **Self-test.** Each scanner first looks up a known-vulnerable test package. If that lookup fails, or a scan crashes, vorwatch raises `LIB-SCAN-ERROR` or `SOFTWARE-SCAN-ERROR` instead of reporting a clean result.
- **Alerts** are `LIB-VULN-WATCH` (HIGH and above, once per package and advisory), `SOFTWARE-EOL-WATCH`, `SOFTWARE-VERSION-WATCH`, `IMAGE-AGE-WATCH` and `NODE-VERSION-WATCH`. Everything runs daily inside `vorwatch check`. The report has a section for each, and the Alert Summary has counters.
- **Needs:** `python3` and internet access to `api.osv.dev` and `endoflife.date`. No API keys.

### Fewer repeat alerts (0.15.1)

A scanner that keeps hitting your site used to raise the same alert every cycle. Path-scanning, adaptive-scan and high-request-volume alerts now fire once per kind and IP per day. The IP is still passed to the ban-candidate log on every cycle.

The apt section of the report no longer reads "none found" when OSV.dev knows of issues that have no apt upgrade yet. It says how many packages are affected.

## New in 0.13.0

### More host checks

`vorwatch check` now also reports:

- **Package files changed** (`PKG-INTEGRITY-WATCH`): once a day it runs `dpkg --verify` and lists system files that a package installed and that have since changed or gone missing. Config files are skipped, since changing those is normal. Debian and Ubuntu only.
- **Risky containers** (`DOCKER-WATCH`): privileged containers, the host network or process list, the Docker socket or a sensitive host folder mounted in, ports published on every interface, and images older than 120 days.
- **Signs of a rootkit** (`ROOTKIT-SIGNS`): libraries forced into every program (`/etc/ld.so.preload`, `LD_PRELOAD`), out-of-tree or unsigned kernel modules, well-known rootkit module names, folders named like `...`, and a listener on a classic backdoor port. This is a short list of general signs. For a full signature scan, install `rkhunter` or `chkrootkit` and Vörwatch will use it.
- **Writable or ownerless files** (`PERMS-WATCH`): once a day, files and folders anyone can write to, and files with no owner. Temp, container and database folders are skipped.
- **Exposed services** (`EXPOSURE-WATCH`): services that listen on every interface and that `ufw` allows in from anywhere. A service the firewall holds back is not reported. Docker publishes ports around `ufw`, so the Docker check covers those.

Each one reports new findings only. The first run records what is already there. Each has an on/off switch, listed under [Configuration](#configuration).

## New in 0.12.0

### Host checks

`vorwatch check` also reports weak SSH and kernel settings, a missing firewall, updates waiting for a reboot, extra root accounts, programs running from `/tmp`, failed services and low resources. The first run records the current state in the data folder (`hardening-state.txt`, `proc-state.txt`, `health-state.txt`); read those once to see what is already there.

It also checks mounts, schedule and sudo file permissions, the clock, logging, odd files in `/dev`, promiscuous network cards, and what was added or removed (accounts, packages, services).

- **Silence a known item:** add `YYYY-MM-DD text` to `allow.txt` in the data folder; it expires on that date.
- **Webhook:** `VORWATCH_WEBHOOK_URL` (https), `VORWATCH_WEBHOOK_LEVEL=urgent|all`.
- **More instant emails:** `VORWATCH_URGENT_ALSO=HARDENING-WATCH:,PROCESS-WATCH:`

### Log rules and more

- `vorwatch rules`: N matching log lines from one address within M minutes (SSH, sudo, nginx). Edit `/etc/vorwatch/rules.conf` to change them.
- `vorwatch rules --explain ADDRESS` shows the lines; `--simulate FILE nginx|ssh|sudo` tries rules on an old log.
- Hidden process or port checks, and file integrity with owner and mode (`VORWATCH_FIM_DIRS`).
- Alerts carry an ATT&CK technique tag; `VORWATCH_ADDRESS_LABELS` adds your own network names.

### Web page and several servers

- `vorwatch html [file]` writes this server's report as one web page.
- `vorwatch fleet [file]` pulls the last 24 hours from the servers in `/etc/vorwatch/fleet.conf` (`name  user@host  [port]`) over SSH keys.
- Two simple log rules flag likely SQL and script injection attempts. Expect misses.

## New in 0.11.1

| Added | What it does |
|---|---|
| `vorwatch probe <site>` | Checks your own site from the outside for setup mistakes |
| Persistence watch | New or changed cron jobs, systemd units, `rc.local`, `ld.so.preload` and SSH keys |
| Setuid watch | New setuid programs |
| Disk watch | A disk at or above 90% |
| Certificate watch | Certificates close to expiry, including the one nginx is serving |
| Token watch | Tokens not rotated, and Cloudflare token expiry (off until configured) |

The first `vorwatch check` records the cron jobs, services, keys and setuid
programs already present and stays quiet about them. Review them yourself once.

## Probe your own site

```bash
VORWATCH_PROBE_SITES="https://example.com" vorwatch probe https://example.com
```

Example output (`+` marks what is new since the last run):

```text
vorwatch probe: https://example.com
 + MEDIUM content policy is report-only: nothing is blocked
   LOW the Server header shows a version number
 - fixed: HIGH no HSTS header
```

| Check | Reports |
|---|---|
| Security headers | Missing HSTS or `X-Content-Type-Options`, framing allowed, version shown |
| Content policy | Missing, report-only, `unsafe-eval`, scripts from any site |
| Cookies | Missing `Secure`, `HttpOnly` or `SameSite` |
| Cross-origin | Another website's origin is trusted |
| Redirects and methods | Open redirect through common parameters, `TRACE` allowed |
| TLS and http | TLS 1.0 or 1.1 accepted, site also served over plain http |
| Exposed files | `.env`, `.git`, database dump and config backups (loopback only) |

- Only sites listed in `VORWATCH_PROBE_SITES` are probed. Probe only sites you own.
- Exposed-file checks need `VORWATCH_PROBE_EXPOSED=true` and
  `VORWATCH_PROBE_RESOLVE=127.0.0.1`, run on the server itself, so your own
  fail2ban rules do not ban you.
- Exit code: `0` nothing new, `1` something new, `2` could not run. Suits cron.
- It is **not** a penetration test: it cannot find flaws in how your application
  behaves, such as one user reading another's data.

## Features

- **File integrity monitoring** — SHA-256 baseline of critical files (`sshd_config`, `passwd`, `shadow`, `crontab`, `nginx.conf`, `authorized_keys`), alerts on any change
- **Listening port baselining** — flags new ports that weren't there when you last captured a baseline
- **Outbound connection tracking** — alerts the first time your server talks to a new IP, cross-referenced against a public threat blocklist
- **Process tree anomaly detection** — flags suspicious parent/child pairings (e.g. nginx spawning a shell)
- **SSH auth cross-reference** — checks recent SSH connection attempts against the threat blocklist
- **nginx anomaly detection** — high-request-volume and 404-scanning detection per source IP, configurable thresholds
- **fail2ban + nginx stats** — bundled into one report
- **Library and software watch** — npm, Python, Go, Rust, PHP, Ruby, Java and .NET lockfiles against OSV.dev, installed tools and Docker images against endoflife.date, the Node runtime, with a self-test so a broken check never looks clean
- **Package vulnerability scanning** — checks your installed package list against [OSV.dev](https://osv.dev)'s free vulnerability database in one batched call, no API key needed. Report output is capped (top packages by CVE count, top CVE IDs per package) so an older box with hundreds of historical findings doesn't blow out the report — full detail always lives in the cache file
- **CISA KEV cross-reference** — cross-checks OSV-found CVE IDs against CISA's [Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (free, no key, actively maintained) so you can tell "OSV found something historical" apart from "this is confirmed being exploited right now" — a KEV match is treated as high-priority and emails immediately if configured
- **Rootkit / backdoor scanning** — shells out to `chkrootkit` or `rkhunter` if either is installed, rate-limited independently of the check cadence
- **CIS-style hardening spot-checks** — sshd config (root login, password auth) and critical file permissions (`/etc/shadow`, `/etc/passwd`), only re-alerts when findings actually change
- **DNS query anomaly detection** *(optional, off by default)* — first-seen queried domain tracking, same pattern as outbound IPs, if you point it at a resolver log
- **Trusted outbound CIDR allowlist** *(optional)* — mark known-good infrastructure (your CDN's edge ranges, mail relay, etc.) so first-seen-outbound-IP alerts stop firing on traffic that isn't actually suspicious; can auto-fetch from a URL (e.g. Cloudflare's published ranges) or be set inline
- **Known-bot annotation** *(optional)* — tags nginx top-5 source IPs with a recognized crawler name (Googlebot, GPTBot, ClaudeBot, etc.) when the user-agent matches, since large cloud IP ranges that host legitimate crawlers alongside bad actors can score misleadingly high on reputation alone
- **Cloudflare edge-blocked probe detector** *(optional, off by default)* -- queries the Cloudflare GraphQL Analytics API for edge-blocked (4xx) requests matching high-value secret paths that never reached your origin nginx logs, via `VORWATCH_CF_API_TOKEN` / `VORWATCH_CF_ZONE_ID`
- **Optional: IP reputation scoring** — grades your top-5 nginx source IPs 1–5 for risk via [AbuseIPDB](https://www.abuseipdb.com) (bring your own free-tier key)
- **Optional: email notifications** — urgent alerts (blocklist hits, file tampering, attack patterns, rootkit hits, KEV matches) send immediately; everything else lands in a scheduled digest, via [Resend](https://resend.com) (bring your own free-tier key)
- **Zero daemon, zero database** — one bash file, runs off cron, state lives in flat files
- **Text and JSON report output** — pipe the JSON output into whatever you already use for monitoring

## Philosophy

Vörwatch is recommend-only by design. It will never run `ufw deny`, never call `fail2ban-client banip`, never touch iptables. Every alert that suggests an action tells you the exact command to run yourself. This is intentional: automated banning based on heuristics has a real false-positive cost on a single production box, and the unknown risk of unattended firewall changes isn't worth the convenience for most single-server setups. If you want auto-remediation, this isn't that tool — pair it with something like [CrowdSec](https://crowdsec.net) instead.

## Requirements

- Linux with `bash`, coreutils, `iproute2` (`ss`), `procps` (`ps`), `curl`
- `sudo` access (several checks need root to read process/socket tables)
- Optional: `fail2ban-client` (for fail2ban stats in reports), `docker` (baseline captures container names if present), `journalctl` (SSH auth cross-reference), `python3` (package vulnerability scanning), `chkrootkit` or `rkhunter` (rootkit scanning)

Nothing else required for the core checks. No package manager dependencies, no runtime, no compiled binary — the optional checks above degrade gracefully (skip themselves) if their tool isn't installed.

## Install

```bash
git clone https://github.com/Vektor-Memory/Vorwatch.git
cd Vorwatch
sudo bash install.sh
```

The installer walks you through setup: data directory, check interval, blocklist source, optional IP reputation key, optional email notifications. Press Enter on any prompt to accept the sensible default.

Prefer no prompts? `sudo bash install.sh --defaults` copies `vorwatch.conf.example` as-is — edit `/etc/vorwatch/vorwatch.conf` by hand afterward.

### npm

```bash
sudo npm install -g @vektormemory/vorwatch
sudo vorwatch-install
```

(The npm package is a thin wrapper around the same bash script — Linux only.)

## Quick start

```bash
vorwatch baseline       # capture current state as "known good"
vorwatch check          # run one detection pass, log findings
vorwatch install        # wire up the cron job(s)
vorwatch status         # confirm everything's live
vorwatch report today   # see what's happened
```

## Commands

| Command | Description |
|---|---|
| `vorwatch baseline` | Capture current state (ports, processes, file hashes) as "known good" |
| `vorwatch check` | Run all detection scenarios, log findings, send urgent emails if configured |
| `vorwatch libs` | Scan lockfiles and installed libraries (npm, Python, Go, Rust, PHP, Ruby, Java, .NET) for known vulnerabilities now |
| `vorwatch software` | Check installed tools and Docker images against end-of-life dates now |
| `vorwatch report [--range R] [--json] [--email]` | Text or JSON report. `R` = `all` \| `today` \| `24h` \| `7d`. `--email` sends the report instead of printing it |
| `vorwatch status` | One-line health check of the monitor itself |
| `vorwatch install` | Install cron job(s) — check always installs; email digest installs only if configured |
| `vorwatch uninstall` | Remove cron job(s) |
| `vorwatch probe <url>` | Outside-in setup checks on a site you own |
| `vorwatch version` | Print version |
| `vorwatch help` | Full usage |

## Configuration

All settings live in `/etc/vorwatch/vorwatch.conf` — plain shell variable assignments, sourced directly. Anything unset falls back to a built-in default. See [`vorwatch.conf.example`](./vorwatch.conf.example) for the full annotated template.

| Variable | Default | Purpose |
|---|---|---|
| `VORWATCH_DIR` | `$HOME/.vorwatch` | Where baseline/alerts/state files live |
| `VORWATCH_BLOCKLIST_URL` | FireHOL level1 netset | Public threat intel feed (Spamhaus DROP + DShield aggregate, free, no key) |
| `VORWATCH_BLOCKLIST_AGE_MAX` | `86400` | Seconds before the cached blocklist re-downloads |
| `VORWATCH_CRON_SCHEDULE` | `*/15 * * * *` | How often `check` runs |
| `VORWATCH_CRITICAL_FILES` | see script | Space-separated list of files to hash and watch |
| `VORWATCH_NGINX_LOG` | `/var/log/nginx/access.log` | nginx access log path |
| `VORWATCH_NGINX_REQ_THRESHOLD` | `200` | Requests-per-IP threshold in the check window before flagging |
| `VORWATCH_NGINX_404_THRESHOLD` | `20` | Distinct-404s-per-IP threshold before flagging as a scan |
| `VORWATCH_NGINX_WINDOW_LINES` | `3000` | How many recent log lines each `check` scans |
| `VORWATCH_ABUSEIPDB_KEY` | unset | [AbuseIPDB](https://www.abuseipdb.com) key — enables 1–5 risk scoring on your nginx top-5 source IPs. Free tier: 1000 checks/day. Only called during `report`, never `check`, and results are file-cached for a week — see [IP reputation scoring](#ip-reputation-scoring) |
| `VORWATCH_IP_REP_CACHE_TTL_DAYS` | `7` | How long a cached reputation score is trusted before re-checking |
| `VORWATCH_EMAIL_TO` | unset | Comma-separated recipient list. Unset disables email entirely | 
| `VORWATCH_EMAIL_FROM` | `Vorwatch <alerts@yourdomain.com>` | Sender address — its domain must be verified in your Resend account |
| `VORWATCH_RESEND_API_KEY` | unset | [Resend](https://resend.com) API key |
| `VORWATCH_EMAIL_FREQUENCY` | `monday` | `daily` or `monday` — controls the scheduled digest cadence |
| `VORWATCH_EMAIL_CRON` | derived from frequency | Raw cron override for the digest send time |
| `VORWATCH_EMAIL_URGENT_COOLDOWN_HOURS` | `4` | Minimum hours between repeat urgent emails of the same category |
| `VORWATCH_VULN_SCAN` | `true` | Package vulnerability scanning via [OSV.dev](https://osv.dev), needs `python3`, no API key |
| `VORWATCH_VULN_CACHE_TTL_HOURS` | `24` | How often to re-scan (OSV.dev is queried once per TTL window, not per check) |
| `VORWATCH_VULN_REPORT_MAX` | `15` | Max packages shown in the report before summarizing the rest |
| `VORWATCH_VULN_IDS_PER_PKG` | `8` | Max CVE/USN IDs shown per package line before summarizing |
| `VORWATCH_LIB_SCAN` | `true` | Library vulnerability scan (npm, Python, Go, Rust, PHP, Ruby, Java, .NET) |
| `VORWATCH_LIB_HOURS` | `24` | Hours between library scans |
| `VORWATCH_LIB_MIN_SEVERITY` | `HIGH` | Lowest severity that raises an alert (`CRITICAL`, `HIGH`, `MODERATE`, `LOW`) |
| `VORWATCH_LIB_ROOTS` | `/home /opt /srv /var/www` | Folders searched for lockfiles |
| `VORWATCH_LIB_MAX_ALERTS` | `12` | Library alerts per run before a "N more" summary line |
| `VORWATCH_SW_SCAN` | `true` | Installed-software and Docker end-of-life check |
| `VORWATCH_SW_HOURS` | `24` | Hours between software checks |
| `VORWATCH_IMAGE_MAX_DAYS` | `270` | Docker image age that raises an alert |
| `VORWATCH_EOL_SOON_DAYS` | `90` | Warn this many days before a release line's end of support |
| `VORWATCH_EOL_EXTRA` | unset | File of extra tools to detect, one `slug\|command\|regex` per line |
| `VORWATCH_NODEWATCH` | `true` | Node.js runtime version check |
| `VORWATCH_ROOTKIT_SCAN` | `true` | Uses `chkrootkit` or `rkhunter` if installed, skipped entirely if neither is present |
| `VORWATCH_ROOTKIT_SCAN_HOURS` | `24` | Minimum hours between rootkit scans, independent of the check cadence |
| `VORWATCH_CIS_CHECKS` | `true` | sshd hardening + critical file permission spot-checks |
| `VORWATCH_DNS_LOG` | unset | Path to a resolver log (dnsmasq/systemd-resolved) — enables first-seen DNS query tracking |
| `VORWATCH_DNS_WINDOW_LINES` | `2000` | How many recent DNS log lines each `check` scans |
| `VORWATCH_KEV_SCAN` | `true` | Cross-references OSV-found CVE IDs against CISA's Known Exploited Vulnerabilities catalog |
| `VORWATCH_KEV_CACHE_TTL_HOURS` | `24` | How often to re-fetch the KEV catalog |
| `VORWATCH_TRUSTED_CIDRS` | unset | Comma-separated CIDRs/IPs that should never trigger a first-seen-outbound-IP alert |
| `VORWATCH_TRUSTED_CIDRS_URL` | unset | Optional URL to fetch a trusted CIDR list from (e.g. Cloudflare's published ranges), merged with `VORWATCH_TRUSTED_CIDRS` |
| `VORWATCH_TRUSTED_CIDRS_AGE_MAX` | `604800` | Seconds before the fetched trusted CIDR list re-downloads (default 7 days) |
| `VORWATCH_KNOWN_BOT_UA_REGEX` | see script | Override the built-in list of known-good crawler user-agents annotated next to nginx top-5 source IPs |
| `VORWATCH_CF_API_TOKEN` | unset | Cloudflare API token (Zone > Analytics:Read) -- enables the edge-blocked probe detector. Unset = no-op, no network calls |
| `VORWATCH_CF_ZONE_ID` | unset | Cloudflare zone ID for the site being monitored |
| `VORWATCH_CF_EDGE_SCAN` | `true` | Toggles the edge-probe check on/off (only active if the token/zone above are set) |
| `VORWATCH_CF_EDGE_WINDOW_MIN` | `15` | Minutes of edge traffic to query per check |
| `VORWATCH_REPORT_EXCLUDE_IPS` | unset | Comma-separated IPs to exclude from the nginx top-5 source IP list in reports (e.g. your own known-safe IP, so it doesn't crowd out real signal) |
| `VORWATCH_PERSIST_PATHS` | cron, systemd, SSH key paths | Folders and files watched for new start-up entries |
| `VORWATCH_SUID_ROOTS` | `/usr /bin /sbin /opt /tmp /var/tmp /dev/shm /home` | Where to look for new setuid programs |
| `VORWATCH_PKGVERIFY` | `true` | Daily check of installed package files with `dpkg --verify` |
| `VORWATCH_PKGVERIFY_HOURS` | `24` | Hours between package file checks |
| `VORWATCH_DOCKER_AUDIT` | `true` | Audit of running containers |
| `VORWATCH_DOCKER_MAX_IMAGE_DAYS` | `120` | Image age that is reported |
| `VORWATCH_ROOTKIT_SIGNS` | `true` | General rootkit signs (preloaded libraries, kernel modules, hiding folders, backdoor ports) |
| `VORWATCH_KNOWN_LKM_NAMES` | a short list | Kernel module names reported as known rootkits |
| `VORWATCH_KNOWN_BACKDOOR_PORTS` | `1524 12345 27665 31335 31337` | Listening ports reported as classic backdoor ports |
| `VORWATCH_PERMS` | `true` | Daily scan for world-writable and ownerless files |
| `VORWATCH_PERMS_HOURS` | `24` | Hours between permission scans |
| `VORWATCH_PERMS_SKIP` | temp, container and system folders | Folders the permission scan skips |
| `VORWATCH_EXPOSURE` | `true` | Services open to the whole internet through `ufw` |
| `VORWATCH_DISK_WARN_PCT` | `90` | Disk fill level that raises an alert |
| `VORWATCH_CERT_WARN_DAYS` | `14` | Days of warning before a certificate expires |
| `VORWATCH_CERT_HOSTS` | names from nginx | Extra hosts to check, as `name[=addr:port]` |
| `VORWATCH_TOKEN_ENV_FILE` | unset | Your `.env` file. Token watch is off until set |
| `VORWATCH_TOKEN_NAMES` | `CF_API_TOKEN` | Variable names to watch in that file |
| `VORWATCH_TOKEN_MAX_AGE_DAYS` | `90` | Alert when a token has not changed for this long |
| `VORWATCH_TOKEN_WARN_DAYS` | `14` | Days of warning before a Cloudflare token expires |
| `VORWATCH_PROBE_SITES` | unset | Space-separated sites you own that `probe` may check |
| `VORWATCH_PROBE_RESOLVE` | unset | IP to connect to, such as `127.0.0.1` on the server |
| `VORWATCH_PROBE_EXPOSED` | `false` | Also ask for files that should never be served (loopback only) |

Token watch reads values without printing them. A Cloudflare token is sent only to Cloudflare, to check it.

## IP reputation scoring

Scoped deliberately narrow: only your nginx **top-5 source IPs by request count** get scored, and only when you run `vorwatch report` — never during the 15-minute `check` cron. That keeps API usage to at most 5 calls per manual report, and a 7-day file cache means repeat visitors (which is most of them — the same scanners hit you weekly) cost zero additional calls after the first lookup.

```
Top 5 source IPs by request count (risk 1-5, 5=critical, via AbuseIPDB):
    198.51.100.10         35 requests  [risk 1]
    198.51.100.50           38 requests  [risk 4] [bot: GPTBot]
    198.51.100.30           17 requests  [risk 2]
    198.51.100.20           8 requests   [risk 5]
    198.51.100.40           5 requests   [risk 1]
```

Note the risk score isn't just a function of volume — a low-traffic IP can still come back as high-risk if AbuseIPDB has real abuse reports against it, which raw request counts alone would never catch. It also isn't request-pattern-aware — large cloud IP ranges (AWS, Azure, GCP) that host legitimate crawlers alongside bad actors often score misleadingly high just for being on that shared infrastructure. That's what the `[bot: ...]` tag above is for: it's a separate, independent signal (the dominant user-agent for that IP, matched against `VORWATCH_KNOWN_BOT_UA_REGEX`) that tells you *why* an IP might be flagged despite being a known-good crawler like GPTBot, Googlebot, or ClaudeBot — a risk-4 GPTBot and a risk-4 unknown scanner are not the same thing, even though AbuseIPDB alone can't tell you that.

Get a free key at [abuseipdb.com](https://www.abuseipdb.com) (1000 checks/day, no credit card). Without a key configured, top-5 IPs just show as `unrated` — everything else in the report works normally.

## Package vulnerability scanning

Scans your installed package list against [OSV.dev](https://osv.dev)'s free vulnerability database in a single batched HTTP call — not one call per package. Needs `python3` (used for correct JSON parsing, not bash regex against nested data); skipped entirely if it's not present. Results are cached for `VORWATCH_VULN_CACHE_TTL_HOURS` (default 24h), so repeat runs don't re-hit the API.

OSV.dev returns every historical CVE/USN ever filed against a package version, including old, low-severity, or already-patched-elsewhere entries — on an older or heavily-packaged box that can mean dozens of packages with hundreds of IDs each. The report caps this at both levels: `VORWATCH_VULN_REPORT_MAX` (default 15) packages shown, sorted by CVE count, with a "N more not shown" footer; and `VORWATCH_VULN_IDS_PER_PKG` (default 8) CVE IDs per package line, with a "(+N more)" suffix. The full, uncapped list always lives in the cache file (`vuln-cache.txt` in your `VORWATCH_DIR`). Alerts are a single summary line per scan ("N packages have known vulnerabilities"), not one alert per package.

Distro-patched versions (e.g. Ubuntu's `+esm3`, `~esm1` suffixes) still get cited by OSV against their base CVE — that's a known OSV limitation, not a sign the package is actually unpatched. A version string carrying a distro security suffix means the fix is already applied even though OSV still lists the CVE.

As of 0.9.0, the report and alert findings are additionally filtered against `apt list --upgradable` (or the equivalent for your package manager) so only packages with an actual patched version available to install are shown — a fully up-to-date box with no real upgrade path will correctly report "none found" instead of surfacing OSV's full historical CVE list. The unfiltered raw scan still lives in the cache file if you want the complete picture.

## CISA KEV cross-reference

A raw OSV finding count is comprehensive but not actionable — a fully-patched box can still show 1000+ historical CVE IDs, most fixed years ago or irrelevant to the installed version. This cross-references every CVE ID OSV finds against [CISA's Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog): a small (a few thousand entries), free, no-key, actively-maintained list of CVEs with *confirmed* real-world exploitation. The intersection — not the raw OSV count — is what actually deserves your attention.

```
-- Actively Exploited (CISA KEV cross-reference) --
  1 CVE ID(s) above are on CISA's Known Exploited Vulnerabilities catalog -- confirmed real-world exploitation, prioritize these first:
    CVE-2024-6387
  Details: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
```

If nothing matches, the report says so explicitly rather than leaving you to infer it from an absent section:

```
-- Actively Exploited (CISA KEV cross-reference) --
  none of the 1395 CVE ID(s) above are on CISA's KEV list -- nothing here has confirmed real-world exploitation
```

A KEV match is treated as high-priority: it appears in the report's "High Priority" section, counts toward the `KEV (actively exploited)` alert-summary line, and — if email is configured — sends immediately, subject to the same per-category cooldown as other urgent alerts.

Only CVE IDs embedded in an OSV finding (e.g. `UBUNTU-CVE-2024-6387` contains `CVE-2024-6387`) can be matched this way; plain USN-only IDs with no embedded CVE are silently skipped. This is a known limitation, not a bug — CISA's catalog is keyed by CVE ID, and USN identifiers aren't a 1:1 mapping.

## Rootkit / backdoor scanning

Shells out to `chkrootkit` or `rkhunter` if either is installed — a no-op otherwise. Rate-limited independently of the 15-minute check cron via `VORWATCH_ROOTKIT_SCAN_HOURS` (default 24h), since a filesystem-wide scan is much heavier than everything else `vorwatch check` does. Any hit is treated as urgent: it's included in the "High Priority" section at the top of every report and, if email is configured, sent immediately.

## CIS-style hardening spot-checks

Not a full CIS benchmark suite — a handful of cheap, high-value checks: `PermitRootLogin` and `PasswordAuthentication` in `sshd_config`, and permissions on `/etc/shadow` and `/etc/passwd`. Only re-alerts when the set of findings actually changes, so a known, unfixed issue doesn't re-fire every 15 minutes forever.

## DNS query anomaly detection

Off by default — not every box runs a local resolver that logs queries. Point `VORWATCH_DNS_LOG` at a resolver log (dnsmasq or systemd-resolved) to enable first-seen domain tracking, the same pattern used for first-seen outbound IPs.

## Noise reduction

Two related features that don't add new checks so much as make the existing ones more signal, less noise.

**Trusted outbound CIDR allowlist.** Sites fronted by a CDN or proxy generate constant "first-seen outbound IP" alerts for connections to the CDN's own rotating edge ranges — that's not suspicious, it's just infrastructure, but Vörwatch has no way to know that by default. Set `VORWATCH_TRUSTED_CIDRS` to a comma-separated list of known-good CIDRs/IPs, or `VORWATCH_TRUSTED_CIDRS_URL` to fetch a list from a URL (Cloudflare's published ranges work well here: `https://www.cloudflare.com/ips-v4`), refreshed every `VORWATCH_TRUSTED_CIDRS_AGE_MAX` seconds (default 7 days). Trusted IPs are still recorded to `seen-outbound-ips.txt` for later audit — they just never generate an alert.

```bash
# /etc/vorwatch/vorwatch.conf
VORWATCH_TRUSTED_CIDRS_URL="https://www.cloudflare.com/ips-v4"
# or, for infra with no published range list:
VORWATCH_TRUSTED_CIDRS="10.0.0.0/8,203.0.113.5"
```

**Known-bot annotation.** AbuseIPDB risk scores reflect the reputation of an IP's /24 or ASN, not the specific request pattern — large cloud ranges (AWS, Azure, GCP) that host legitimate crawlers alongside bad actors often score misleadingly high just for being on that shared infrastructure. The report's nginx top-5 source IPs get annotated with a recognized crawler name (from the dominant user-agent) when one matches a built-in list covering Googlebot, Bingbot, GPTBot, ClaudeBot, PerplexityBot, and a dozen others — override the list entirely with `VORWATCH_KNOWN_BOT_UA_REGEX` if you want to add or restrict it. This is purely a display annotation; it doesn't change the risk score or suppress any alert.

## Email notifications

Bring your own [Resend](https://resend.com) account (free tier available, no credit card for low volume). You'll need a domain verified in Resend for the `From` address to deliver — Resend's dashboard walks you through the DNS records.

Two tracks:

- **Urgent** — blocklisted outbound connections, blocklisted SSH source IPs, critical file changes, nginx volume/scan-pattern anomalies, rootkit hits, and CISA KEV matches email immediately when `vorwatch check` finds them, subject to a per-category cooldown (default 4 hours) so a sustained attack sends one email per category per window, not one every 15 minutes.
- **Digest** — everything else (new listening ports, suspicious process trees, routine first-seen outbound IPs not on the trusted CIDR list, CIS findings, vulnerable packages, first-seen DNS queries) lands in a scheduled report, sent weekly (Monday, configurable) or daily, your choice.

If email fails — bad key, network hiccup, whatever — it fails silently and never affects `check` or `report`'s own exit code. Monitoring itself never depends on the email path working.

## Sample report

```
============================================================
 Vörwatch — VPS Anomaly Detection — Text Report
 Generated: 2026-07-17 08:30:54 UTC
 Range: today
============================================================

-- High Priority (blocklist matches + integrity/rootkit/KEV hits) --
  none

-- Alert Summary (today) --
  Total alerts:           103
  New listening ports:    0
  Critical file changed:  0
  First-seen outbound IP: 103
  Blocklisted outbound:   0
  Suspicious proc tree:   0
  Blocklisted SSH source: 0
  CIS hardening findings: 0
  Rootkit findings:       0
  First-seen DNS queries: 0
  Vulnerable packages:    0
  KEV (actively exploited): 0

-- System Vitals --
  Load average: 0.00, 0.00, 0.05
  Memory:       2402MB/23988MB used (10%)
  Disk (/):     46G/146G used (32%)
  Uptime:       up 9 weeks, 4 days, 20 hours, 42 minutes

-- fail2ban --
  sshd                     total_failed=41605    currently_banned=0      total_banned=1487

-- nginx (current log file only) --
  Requests logged:        449
  Top 5 source IPs by request count (risk 1-5, 5=critical, via AbuseIPDB):
    198.51.100.10       35 requests  [risk 1]
    198.51.100.50         38 requests  [risk 4] [bot: GPTBot]
  ...

-- Package Vulnerabilities (OSV.dev, cached) --
  1 package(s), 1 total CVE/USN ID(s) found (via OSV.dev, includes historical/low-severity entries)
  ...
  and 1 more package(s) not shown (see vuln-cache.txt for the full list)
  Look up any ID at: https://osv.dev/vulnerability/<ID>

-- Actively Exploited (CISA KEV cross-reference) --
  none of the 1 CVE ID(s) above are on CISA's KEV list -- nothing here has confirmed real-world exploitation

-- Rootkit Scan --
  Last scan: 3h ago (runs at most every 24h)
```

High-priority findings are always at the top; the raw per-IP alert log is always at the bottom. Everything that matters most is closest to your eyes first.

## Log rotation

`install.sh` writes `/etc/logrotate.d/vorwatch` automatically, pointed at whatever `VORWATCH_DIR` you configured — weekly rotation, 8 weeks retained, `copytruncate` so the running check doesn't lose its file handle mid-write.

## Uninstalling

```bash
vorwatch uninstall        # removes cron job(s)
sudo rm /usr/local/bin/vorwatch /etc/logrotate.d/vorwatch
sudo rm -rf /etc/vorwatch ~/.vorwatch   # or wherever VORWATCH_DIR pointed
```

## Contributing

Issues and PRs welcome. A few things worth knowing before you dig in:

- No targeted `sed`/sudo patches on deployed installs — this is a single-file script, edit it whole
- New checks should follow the existing `alert()` pattern and stay recommend-only
- If a check might reasonably run every 15 minutes forever, make sure it's either genuinely idempotent (only fires on real state change) or has a dedup/cooldown mechanism — a couple of the early checks didn't and it's a known rough edge

## License

Apache License 2.0 — see [LICENSE](./LICENSE).
