# Vörwatch v0.17.0

Security monitoring for a Linux server, run from cron. It looks for early signs of a break-in and for weak or out-of-date software, writes what it finds to a log, and can tell you about it.

0.17.0 is not yet released.

It is alert only. It never blocks, bans, fixes or deletes anything.

No daemon and no database: a bash script, with Python helpers for the larger checks. Free and open source (Apache-2.0).

## Install

```bash
git clone https://github.com/Vektor-Memory/Vorwatch.git
cd Vorwatch
sudo bash install.sh              # asks a few questions
sudo bash install.sh --defaults   # or: no questions, edit the config afterwards
```

With npm: `sudo npm install -g @vektormemory/vorwatch && sudo vorwatch-install`.

Then set `VORWATCH_DIR="/var/lib/vorwatch"` in `/etc/vorwatch/vorwatch.conf`, so your runs and cron use the same data folder, and:

```bash
sudo chown root:root /etc/vorwatch/vorwatch.conf
sudo vorwatch baseline   # record what is normal now
sudo vorwatch check      # run all checks once
sudo vorwatch install    # run the checks every 15 minutes
sudo vorwatch status     # is it set up
sudo vorwatch report     # what it found
```

**Run it as root.** Without root, Vörwatch cannot read `/etc/shadow` or see other users' programs. It never stops to ask for a sudo password: it carries on with what your account can read, and `baseline` says that account changes are not watched.

**Root's cron needs root's files.** If `vorwatch install` is run as root, the config and data folder must belong to root, or the scheduled run skips them:

```bash
sudo chown root:root /etc/vorwatch/vorwatch.conf
sudo chown -R root:root /path/to/your/data/folder
```

`install.sh --defaults` gives the config to the user who ran `sudo`, so run the command above. The questions version of `install.sh` ends by offering to run `baseline` and `install` as root and gives root the config; its data folder is `/var/lib/vorwatch` unless you type another.

**After fixing something**, run `sudo vorwatch check --now`, then `sudo vorwatch report`. A plain `check` repeats the application, library, software, posture and file scans only once a day, so the report can still show what you have just fixed.

**The first run** lists what is wrong now under "Host Checks" and the sections below it. For the host checks, only later changes are logged as alerts, so read the sections, not only the alert counts.

## Upgrade

```bash
cd Vorwatch && git pull
sudo bash install.sh     # answer N to keep your config
```

Your config, `app-allow.conf`, baseline and history are kept.

`install.sh` records what it installed, so the file watch does not report Vörwatch's own new files. A later change to any of them still alerts. The first posture check after an upgrade raises one summary line, not an alert per finding.

To go back, run `sudo bash install.sh` from the older version's folder. Data written by 0.17.0 works with 0.16.0.

## What it checks

| Area | Examples |
|---|---|
| Server | changed files, new listening ports, new cron jobs, services and SSH keys, new setuid programs, account changes, rootkit signs, hardening, disk and health |
| Network | first connection to a new address, addresses on a threat blocklist, certificate expiry |
| Web logs | scanning and request floods in nginx logs, log rules for SSH and sudo |
| Software | vulnerable system packages and libraries, known-exploited CVEs, end-of-life tools and Docker images |
| Your apps | exposed secrets and files, open admin pages, risky request handling in code |
| Posture | server and container config, CI and git, risky dependencies, users and sudo rules |

## Outside calls

There is no telemetry and no Vörwatch server. Nothing is sent to its authors.

**On by default** (made with no setup):

| What | Goes to | Sends |
|---|---|---|
| Package and library vulnerabilities | api.osv.dev | names and versions |
| Known-exploited list | www.cisa.gov | nothing, a download |
| End-of-life dates, Node releases | endoflife.date, nodejs.org | product names; nothing |
| Threat blocklist | raw.githubusercontent.com | nothing, a download |

**On, but idle until you give a key or address:** CrowdSec, trusted address ranges, Cloudflare edge and token checks, AbuseIPDB, email through Resend, your webhook, and forwarding from the dashboard.

**Off until you turn them on** (all new outside services): Hetzner and DigitalOcean firewalls, AWS, Azure and GCP posture, Cloudflare settings, certificate records (crt.sh), mail DNS records, EPSS, Kubernetes, registry pull, signature checks, Maven Central, Fedora and Amazon Linux image advisories, pull request comments from CI, Slack, Telegram, Discord, Teams, ntfy, PagerDuty, a second webhook, a signed webhook, Google Chat, Jira, GitHub Issues, remote syslog, the live key check, and anything that uses a model (explanations and `ai-scan`).

```bash
vorwatch cloud list             # every service, its switch, what it sends
sudo vorwatch cloud on NAME     # or off NAME
sudo vorwatch cloud offline on  # block all outside calls
sudo vorwatch cloud ledger      # what was called
```

## Commands

| Command | What it does |
|---|---|
| `baseline`, `check`, `report`, `status` | daily use |
| `install` | add the cron jobs |
| `uninstall [--purge]` | remove cron jobs and installed files; `--purge` also deletes settings and data |
| `app`, `libs`, `software`, `posture` | run one group of checks now |
| `quantum` | quantum-safe readiness of SSH and your https sites (information only) |
| `triage` | one ranked list of findings; `triage ignore` sets one aside |
| `rules test`, `rules run` | your own code rules; `VORWATCH_CUSTOM_RULES` adds them to the app scan |
| `tracee` | alerts from an Aqua Tracee log you run yourself (off by default) |
| `iam`, `k8s`, `runtime`, `image`, `verify` | users and sudo, clusters, running programs, container images, checksums |
| `taint`, `data` | request input followed across files; personal data in files |
| `sbom`, `sarif`, `export`, `html` | reports for other tools |
| `schedule`, `pr-comment`, `ai-scan`, `keycheck` | timed reports, comment text, model review (opt-in), live key check (opt-in) |
| `engines` | other scanners you installed (Trivy, Hadolint, Checkov, Gitleaks, Semgrep, Opengrep); `engines install` downloads them (not Semgrep, plus gosec) if you ask |
| `rules`, `probe`, `inventory`, `fleet`, `ci`, `onboard`, `notify` | log rules, your own sites, several servers, CI, first setup, test alert channels |
| `confirm`, `opinion`, `evidence`, `import-strix` | look again at findings (below) |
| `cloud` | outside services |

`vorwatch help` lists them.

## Looking again at findings

- `vorwatch confirm` lists the requests it would make; `--yes` makes them. HEAD (GET if refused), one a second, at most 20, only loopback sites in `VORWATCH_PROBE_URLS`, no query strings. An answer means reachable, not exploitable.
- `vorwatch opinion FILE --number N` asks your model (`vorwatch cloud on ai`) and writes a suggestion to a new file. No patch is applied.
- `vorwatch evidence [--format text|md|html] [--out F]` writes a report: plain-language summary, top actions, findings, what was not checked, fixes and accepted risks. The HTML document prints to PDF and opens in Word.
- The email digest (`vorwatch report --email`) carries the same report as HTML with a text part and the full Markdown attached. It uses the `email` switch, offline mode and the record of outside calls.
- `vorwatch schedule add NAME --every weekly --day mon --time 08:00 --tz Australia/Sydney --to you@example.com:full:html` sends the report when you choose (`vorwatch schedule --help` lists the options). `vorwatch check` sends what is due, so no extra cron entry is needed. Urgent alerts and the existing digest are unchanged.
- `vorwatch projects` shows grade and merge gate per project folder; `vorwatch schedule add NAME --project FOLDER` reports on one of them.
- `vorwatch import-strix RUN_FOLDER` reads Strix results into `triage`. Its scripts and requests are left out.
- `skills/vorwatch-findings/SKILL.md` tells a coding agent how to read findings safely.

The idea of checking a finding again and filing evidence comes from [Strix](https://github.com/usestrix/strix) (Apache-2.0). No Strix code is included.

## Settings

`/etc/vorwatch/vorwatch.conf`; every option is described in [`vorwatch.conf.example`](./vorwatch.conf.example). It is run as shell code, so it must belong to root or to you and not be writable by everyone.

- Data folder: `VORWATCH_DIR` (default `~/.vorwatch`). It holds copies of `/etc/passwd` and `/etc/shadow` for change detection, so treat it as sensitive.
- Monitoring: `vorwatch-check` and `vorwatch-exporter` find the same folder (`--dir`, `VORWATCH_DIR`, the config file, then `~/.vorwatch`). A separate monitoring user needs `--dir` and read access.
- Silence a known alert: add `YYYY-MM-DD text` to `allow.txt` in the data folder. It lasts until that date.
- App check false positives: `/etc/vorwatch/app-allow.conf`, one `<check> <path or URL> <text>` per line, wildcards allowed.
- Email and webhooks: see the example config.

## Dashboard and AI clients

A local dashboard (built from the `ui` folder) shows findings and reports, with optional team sign-in. `vorwatch-mcp` lets an AI client read your results; it changes nothing. With a hosted model, what it reads leaves your server.

## Code checks and languages

Code results have two precision tiers. The default shows the higher-precision ones. The extra tier is always counted and is shown with `--extra-tier`; it finds more, with more false alarms in some categories.

Coverage for JavaScript, TypeScript, Go, PHP and Ruby is **basic**: expect missed problems. None of the benchmarks measures these languages.

Pattern rules also cover PowerShell, Windows batch, Perl, Lua, R, Julia, Tcl, Groovy, Visual Basic .NET, VBScript and VBA, classic ASP, Objective-C, Elixir, Erlang, Clojure, SQL dialects, F#, OCaml, Haskell, Nim, Crystal, Apex, Solidity, ColdFusion, Pascal, GDScript and Zig. They look at one line at a time and do not prove that outside input reaches it. Most have a handful of rules, and their false alarms have not been measured on real code for most of these languages. `vorwatch doctor` lists which languages are read by data-flow and which by pattern rules.

## Benchmarks

Held-out halves, 2026-12-25, score = true positive rate minus false positive rate.

| Held-out half | Default | With `--extra-tier` |
|---|--:|--:|
| OWASP BenchmarkPython | 78.8 | 85.9 |
| OWASP BenchmarkJava | 87.5 | 87.5 |
| NIST Juliet Java | 79.7 | 89.0 |
| NIST Juliet C/C++ | 62.9 | 80.8 |
| NIST Juliet C# | 76.4 | 91.3 |

**Vorwatch's rules were tuned on all five of these benchmarks.** The held-out half shares code templates with the development half, so these are not independent results or detection rates for your code. Losses include unsafe deserialisation at 0 on BenchmarkPython, null dereference at 0 on Juliet Java, path traversal at 48 and memory release at 59 on Juliet C/C++, and cleartext at 47 on Juliet C# (all cases).

## Needs

Linux with bash, coreutils, `ss`, `ps` and `curl`. `python3` for the vulnerability, application and posture checks. Optional: Docker, journald, fail2ban, `chkrootkit` or `rkhunter`, gitleaks, trivy, semgrep.

## Limits

- It finds common signs and known problems. It is not a penetration test and will miss things.
- Installed on one server (aarch64) only; new-user runs were also made in Ubuntu 24.04 and Debian 12 containers (x86_64). The AWS API check has connected (identity, IAM summary and users, bucket list) on a new account where an organisation policy refused the S3 account block, security group, RDS and CloudTrail reads, so those are untested. The Azure API check has run without errors on an empty subscription, so its rules are untested on real resources. Cluster and chat services have not been tried against the real providers. Registry pull was tried on one public image only. The dashboard has been built as a static aarch64 binary and installed on one server.
- Severity and confidence are judgements, not measured rates.
