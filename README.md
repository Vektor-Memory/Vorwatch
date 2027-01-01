# Vörwatch

<img src="docs/vektor-mark.png" alt="Vektor Memory" width="80">

**A Vektor Memory solution.** [Documentation](https://vektormemory.com/docs/vorwatch)

Security monitoring for a Linux server. It looks for early signs of a break-in, weak settings, vulnerable or out-of-date software and risky code in your apps, then writes down what it found and can tell you about it.

This page describes release 0.17.0.


<img width="1600" height="860" alt="vorwatch-0-17-0-slide3" src="https://github.com/user-attachments/assets/07436cf9-53d4-4b6f-a03a-910499efeeea" />
<img width="1600" height="860" alt="vorwatch-0-17-0-slide2" src="https://github.com/user-attachments/assets/4b509c44-bdfe-4204-a877-994813b31dfd" />
<img width="1600" height="860" alt="vorwatch-0-17-0-slide1" src="https://github.com/user-attachments/assets/eb4ca3c4-c1a7-4f20-ad26-397ecf801898" />
<img width="1600" height="860" alt="vorwatch-0-17-0-slide4" src="https://github.com/user-attachments/assets/286f2243-f8df-4799-ba8d-738d2ee43896" />




## Install

Install these first: Linux with bash, coreutils, `git` (to clone), `ss` (package iproute2), `ps` (procps), `curl`, cron (`crontab`) for scheduled checks (`install.sh` warns at the start when one is missing; without `ss` the baseline holds no ports), and `python3` 3.9 or newer for most checks. Optional, used if present: Docker, journald, fail2ban, `chkrootkit` or `rkhunter`, gitleaks, trivy, semgrep. More setup detail is in [docs/README.md](docs/README.md).

```bash
sudo git clone https://github.com/Vektor-Memory/Vorwatch.git /usr/local/src/Vorwatch
cd /usr/local/src/Vorwatch
sudo bash install.sh                            # asks a few questions, offers to start
sudo vorwatch check && sudo vorwatch report     # run once, read the result
```

Keep the copy in `/usr/local/src` (or anywhere outside `/home`, `/root`, `/opt`, `/srv` and `/var/www`). The checks read those folders, and the copy's test files are unsafe on purpose, so there they fill your report with findings that are not about your server. `install.sh` warns when it runs from such a folder.

The first check, and `check --now`, take a few minutes (about 3 in our test containers) and print only a start line; the result is in the report. On a server with no `sudo` where you are root, leave `sudo` out.

It installs on Linux only. Say yes at the end of `install.sh` to record a baseline and add the cron job. The baseline treats whatever is already on the server as normal, so read the sections of your first report and not only the alert counts. Root sign-ins are the exception: the first check sends an urgent `NEW-ROOT-SIGNIN` for each way in as root still in the sign-in logs (your own included; ten at most, then one line naming the rest).

Run it as root. Without root it cannot read `/etc/shadow` or see other users' programs. If you use `install.sh --defaults` and then run it as root from cron, set `VORWATCH_DIR="/var/lib/vorwatch"` in `/etc/vorwatch/vorwatch.conf` and give root that file (`sudo chown root:root /etc/vorwatch/vorwatch.conf`), or the scheduled run skips it.

After fixing something, run `sudo vorwatch check --now`: without `--now`, a check skips the daily scans already run that day.

## What you get alerted about

Each check writes what it finds to a local log. With email or a chat channel set up, these are sent as urgent:

- a connection to, or SSH attempt from, a blocklisted address
- a changed critical file: `sshd_config`, `/etc/crontab`, `nginx.conf` and root's `authorized_keys` by default (`VORWATCH_CRITICAL_FILES`). Root's own crontab, `/etc/cron.d`, services and other SSH keys are watched too, but those changes are in the report and digest, not sent as urgent
- a new way in as root (`NEW-ROOT-SIGNIN`): root signing in over SSH, by `su` or on the console from a key, address, account or console not seen before (first sudo use by an account is in the report)
- an SSH sign-in by any other account from a new network, or a sudden change in the sign-in log (`LOGIN-WATCH`). The first check learns quietly, and these alerts name the network, not the full address
- request floods and path scanning in nginx logs
- a rootkit scan finding
- software on the CISA known-exploited list

Email also treats certificate and watched-token warnings as urgent. Everything else is in the report and the scheduled email digest. Chat channels can be set to send all alerts (`VORWATCH_NOTIFY_LEVEL=all`). It only alerts: it never blocks, bans or fixes anything it watches, unless you put a [block rule](docs/BLOCK.md) into nginx, Apache or Caddy yourself (off by default). Such a rule checks one place, the request line (default) or one header: attacks elsewhere, including a request body, pass.

## Why and who for

Small servers are often set up once and then left alone. Packages age, a config file gets opened up, a secret ends up in a web folder, and nobody notices.

Vörwatch is for people who look after one server or a handful: developers, small teams, self-hosters. It runs from cron as a bash script with Python helpers. No daemon, no database, no account to create. Free and open source (Apache-2.0).

## What it checks

| Group | What it looks at |
|---|---|
| Server changes | changed files, new listening ports, cron jobs, services, SSH keys, setuid programs, account changes, rootkit signs |
| Server health and hardening | hardening settings, users and sudo rules, running programs, disk and health, databases and admin panels open to the internet, scheduled jobs you name |
| Network and logs | first connection to a new address, threat blocklist, certificate expiry, scans and floods in nginx logs, SSH and sudo log rules |
| Software | vulnerable system packages and libraries, known-exploited CVEs, end-of-life tools and Docker images, programs still running a library an update replaced |
| Supply chain | risky dependencies, install scripts, look-alike names, suspicious behaviour in installed JavaScript and Python packages |
| Your apps | exposed secrets and files, open admin pages, unsafe handling of request input, personal data in files |
| Config and infrastructure | Docker, compose, nginx, systemd, PM2, Kubernetes, Terraform, CloudFormation, ARM, Bicep, Helm |
| CI and git | workflow and repository settings |
| Images and artifacts | packages in saved or pulled container images, checksums and signatures |
| Cloud accounts (opt-in) | AWS, Azure and Google Cloud posture; Hetzner and DigitalOcean; Cloudflare, DNS and certificate records; end of domain registration |

Findings can be ranked into one list (`vorwatch triage`), set aside with a reason and an end date, and tracked with CVE history. It also writes SBOMs (CycloneDX, SPDX), VEX, SARIF, JSON, syslog, JUnit, AWS Security Hub (ASFF, not checked against AWS), HTML and an evidence report.

You can add your own checks as data files ([docs/CHECKS.md](docs/CHECKS.md)) and your own code rules ([docs/RULES.md](docs/RULES.md)). Commands are listed in [docs/COMMANDS.md](docs/COMMANDS.md), and `vorwatch doctor` shows what your machine supports.

Opt-in commands, run when you ask:

| Command | What it does | Limits |
|---|---|---|
| `vorwatch deep-secrets history` or `image` | secrets in git history and container image layers | binary and large files are skipped and said so; zstd layers untried |
| `vorwatch reach` | says which vulnerable packages your code imports, and whether a chain of calls leads into the affected function (Python, JavaScript, Go, Rust, Ruby, Java) | reads imports and the installed libraries, runs nothing; most advisories list no functions (about one in five does in the Go and Rust databases, almost none elsewhere), so most need `vorwatch cloud on fix-commits`, and many stay unknown |
| `vorwatch gobin` | module versions inside Go programs, checked against OSV.dev | |
| `vorwatch userflow` | your own data-flow sources, sinks and sanitisers (Python, JavaScript/TypeScript, Go, Ruby, PHP) | not part of `ci` or `app` |
| `vorwatch ticket-close` | closes library tickets whose finding is gone | run on live GitHub Issues, and on Jira Cloud with made-up scan data |
| `vorwatch send defectdojo` or `issues` | findings from a SARIF file to your DefectDojo, or as GitHub issues | off by default; tested against local stand-ins only |
| `vorwatch send splunk`, `elastic`, `datadog` or `sonarqube` | findings to your Splunk, Elasticsearch or Datadog, or into a SonarQube import file | off by default; tested against local stand-ins only |

## Languages

There are two kinds of code check.

| Kind | Languages | What it means |
|---|---|---|
| Data flow | Python, Java, C#, C/C++ | follows outside input towards a risky call, across files in places |
| Data flow, basic | JavaScript, TypeScript, Go, PHP, Ruby, Kotlin, Rust, Swift, Scala | same idea, thinner coverage. Expect missed problems |
| Pattern rules | shell, Dart, PowerShell, Windows batch, Perl, Lua, R, Julia, Tcl, Groovy, Visual Basic .NET, VBScript and VBA, classic ASP, Objective-C, Elixir, Erlang, Clojure, SQL dialects, F#, OCaml, Haskell, Nim, Crystal, Apex, Solidity, ColdFusion, Pascal, GDScript, Zig | one line at a time. Does not show that outside input reaches it |

"Basic" in this table compares languages with each other. The code scan as a whole is also graded basic in [docs/PARITY.md](docs/PARITY.md) (row G10): the gap is recall on unseen code.

Most pattern languages have only a handful of rules, and for most of them false alarms have not been measured on real code.

Results come in two tiers. The default shows the higher-precision ones. `--extra-tier` shows more, with more false alarms.

**Extra-tier findings do not fail the CI gate** and do not change the grade. They are counted in the output and kept in `vorwatch-triage.json`. With `--extra-tier` they are listed and count at their own severity. SQL findings with no traced request are LOW, so `--fail-on HIGH` passes them even then.

The extra tier holds, among others: SQL text built from a value that was not traced to a request (Go, PHP, Ruby), Python pages built in another function, Python file paths that reach another function changed or checked in some way, values that only local scoring reads as a secret, SQL joined inside `.sql` scripts, committed `.env` files in which nothing looks like a secret, LOW hardening results from rendered Helm chart templates, and hard-coded secrets in more kinds of test files. Such a finding can still be a real hole, for example when a controller hands input to a query in another class.

## Alerts

Besides the local log, alerts can go to:

- email (through Resend) and webhooks, including a signed webhook
- Slack, Telegram, Discord, Microsoft Teams, Google Chat, ntfy, PagerDuty
- Gotify, Mattermost, Matrix, Zulip (tested against local stand-in servers only)
- Jira and GitHub Issues tickets
- remote syslog

Healthchecks or Uptime Kuma can get a ping when each check ends, and warn you when the pings stop (also tested against stand-ins only).

Each needs your own key or address in `/etc/vorwatch/vorwatch.conf`, and every chat and ticket channel must also be switched on, for example `sudo vorwatch cloud on slack` (names: `vorwatch cloud list`). `vorwatch schedule` sends the full report daily, weekly, monthly, quarterly or on a cron line. `sudo vorwatch notify --test` sends a test message to every chat and ticket channel that is set up (not email).

Common secret names and token shapes are masked before an alert is sent, and in reports and exports. Masking works on patterns and can miss secrets, so do not treat an alert channel as safe for them. Known gaps in masking: a bare 40-character AWS secret key with no label; the tail of a quoted value that holds an escaped quote; `alerts.log` and the state files stay unmasked on the server; `vorwatch report` needs python3 to mask and prints unmasked, with a warning, without it.

## Dashboard and AI clients

A local web dashboard shows findings, CVEs, projects, attack paths, coverage, history, reports, servers and team work. It listens on loopback only, so reach it over an SSH tunnel. It has optional team sign-in with three roles, a second factor, and sign-in through a reverse proxy.

`sudo bash install.sh --with-dashboard` also downloads a preview build for Linux x86_64 or aarch64 and checks its SHA-256; without that option the dashboard is not installed. The preview is older than the newest dashboard features ([docs/GUI.md](docs/GUI.md)). Or build it from the `ui` folder with Rust: see [docs/GUI.md](docs/GUI.md).

`vorwatch-mcp` lets an AI client read your results without changing anything. With a hosted model, what it reads leaves your server: see [docs/MCP.md](docs/MCP.md).

`vorwatch agents` flags risky AI tool settings (MCP) and agent APIs open to the network. Alerts only.

## CI and editors

- `vorwatch ci` scans a repository and writes SARIF and GitLab reports to `vorwatch-reports/` in it (add that to `.gitignore`). Run it as yourself in your checkout, not with `sudo`: root would own the reports. On an installed server it then runs with built-in settings and makes no outside lookups
- templates in `templates/ci/` for GitHub Actions, GitLab, Bitbucket, Azure Pipelines, Jenkins and CircleCI
- a merge gate file for severity limits, known-exploited findings, new findings and licences
- a GitHub workflow for line notes on pull requests
- a small VS Code extension: [Vorwatch findings](https://marketplace.visualstudio.com/items?itemName=vektor-memory.vorwatch-findings) in the Visual Studio Marketplace, source in `vscode/`

The GitHub Actions and GitLab templates have run on hosted runners; the other four have not. The extension has run in VS Code on Windows only. It shows results; to scan from it you also need Vorwatch 0.17.0 or later. See [docs/CI.md](docs/CI.md).

## Privacy and outside calls

There is no telemetry and no Vörwatch server. Nothing is sent to its authors.

Some checks do call other services. These are **on by default**:

| What | Goes to | Sends |
|---|---|---|
| Package and library vulnerabilities | api.osv.dev | names and versions |
| Known-exploited list | www.cisa.gov | nothing, a download |
| End-of-life dates | endoflife.date | product and Docker image names |
| Node releases | nodejs.org | nothing, a download |
| Threat blocklist | raw.githubusercontent.com | nothing, a download |

Email, webhooks, CrowdSec, AbuseIPDB, trusted address ranges, Cloudflare edge and token checks and dashboard forwarding are on but do nothing until you give a key or address. Other outside services are off until you turn them on, including cloud accounts, registry pulls, the live key check and anything that uses a model.

```bash
vorwatch cloud list             # every service, its switch, what it sends
sudo vorwatch cloud offline on  # block them all
sudo vorwatch cloud ledger      # what it tried to call, also calls that failed
```

Scanners you installed yourself are separate programs, and Vörwatch cannot block their network use. The data folder holds copies of `/etc/passwd` and `/etc/shadow` for change detection, so treat it as sensitive. Full list: [docs/CLOUD-AND-PRIVACY.md](docs/CLOUD-AND-PRIVACY.md).

## Limits

It finds common signs and known problems. It will miss things, so a clean result does not prove that code or a server is safe. It is not a penetration test, an audit or a certification. An attacker with root can edit Vörwatch and its records, and activity between runs can be missed. Severity, confidence and ranking are judgements, not measured rates.

**Where it has run:** installed on one aarch64 server, plus new-user runs in Ubuntu 24.04 and Debian 12 containers on x86_64.

**Tested only against mocks or stand-ins:**

- the 106 extra cloud posture checks
- registry sign-in
- `vorwatch send` (DefectDojo upload, GitHub issues from findings, Splunk, Elasticsearch and Datadog)

**Not tried live, or only partly:**

- tickets: created and closed on live GitHub Issues (test repository) and Jira Cloud (made-up scan data). Jira Data Center not tried
- Slack: one real test message only; alerts raised by `vorwatch check` itself were not sent there. Telegram and the other chat services not tried. Gotify, Mattermost, Matrix, Zulip, Healthchecks and Uptime Kuma: local stand-in servers only
- AWS has read one new, nearly empty account; regional services were read in one region and refused by an organisation policy in the others. Azure ran on an empty subscription only. Google Cloud accepted the token and the project refused all four checks. DigitalOcean: an empty account only. Hetzner: the token was rejected, so its checks have not run
- databases and panels open to the internet: not run on a server with a public address. Rules were compared in containers, nftables with real `nft` output and firewalld with real connections (IPv4, one port)
- programs needing a restart: tried with real library updates in containers, systemd services included, not on a real server
- backup checks: restic, borg and kopia run for real on local repositories, borg over SSH and kopia over SFTP from a second container, Tarsnap only with stand-ins
- the block rule: nginx, Apache and Caddy in temporary containers with made-up requests; never on a production server
- probed-route matching: run by hand once on a live internet server (2026-12-30): its real logs were read, and the probe it found had been written into a separate test log
- Kubernetes: a local test cluster only
- certificate and model endpoint checks
- domain and mail record checks: one healthy domain only; problems were found on stand-in servers
- reverse-proxy sign-in, the Azure, Bitbucket, Jenkins and CircleCI templates, VS Code on Linux and macOS
- Tracee: one capture from a running Tracee, on a hosted runner

The package behaviour checks read text signs. They are not proof, and hidden variants are missed.

## How a release is checked

Passing tests is where checking starts. Before a release, several AI reviewers each take one area and try to break it, and a person decides what ships.

- A finding needs a command that fails on it, and a code fix gets a test that failed before and passes after.
- The next round attacks what the last one changed.
- What was checked, and what was not, is written down. A code change reopens its area.

Blockers an outside AI reviewer reported on eight release candidates in a row, oldest first (31 December 2026 to 1 January 2027):

| 6efb442 | e5069f9 | c016d4b | 6e5eb50 | db83376 | 5ec1781 | fdd71a6 | 848cb60 |
|--:|--:|--:|--:|--:|--:|--:|--:|
| 11 | 19 | 4 | 4 | 18 | 11 | 7 | 5 |

After the last of these, a first round of reviewers working in parallel (14 of 15 reported) found 16 more. A second round found and fixed more, including two that showed only by running the software on the merged code: checks never ran on Alpine, and a failed lookup stopped the library scan. A falling count from one reviewer did not mean the faults had run out. These numbers show problems found and fixed, not that none are left. The reviews differ in scope, so this is not a defect rate.

## Benchmarks

**The high scores below do not carry over to real code.** Vörwatch's rules were tuned on these five suites. On real vulnerabilities it had not been tuned on, the default tier finds very little.

Tests on real or third-party code, with our own line-matching scorers, OpenSSF and CASTLE measured on 2026-12-30 (commit 06f7e57); CrossVul on 2026-12-29 and unchanged since. **The OpenSSF and CrossVul rows are no longer independent:** later on that day rules were added after studying one half of their CVEs, split by CVE number. The figures for the other half, which was not studied, are given below the table.

| Real-world or third-party test | Default | With `--extra-tier` |
|---|--:|--:|
| OpenSSF CVE Benchmark, JavaScript and TypeScript: flagged on the exact line, of 218 CVEs | 14.2% | 38.5% |
| CrossVul PHP fix pairs: found, by file (177 injection-type) | 2.3% | 9.0% |
| CrossVul Ruby (55) | 3.6% | 12.7% |
| CrossVul JavaScript and TypeScript (66) | 3.0% | 19.7% |
| CrossVul Go (6, too few to measure) | 0% | 0% |
| CASTLE C250, hand-written C programs: recall | 18.0% | 22.7% |

| Half not studied | Default | With `--extra-tier` |
|---|--:|--:|
| OpenSSF, exact line, of 112 CVEs | 15.2% | 36.6% |
| CrossVul PHP, found (95) | 0% | 8.4% |
| CrossVul Ruby (43) | 4.7% | 16.3% |
| CrossVul JavaScript and TypeScript (25) | 8.0% | 12.0% |

Within 5 lines, OpenSSF is 15.1% (45.0% with `--extra-tier`), and 15.2% (40.2%) on the half not studied. Before the new rules (commit 4336831, also 2026-12-29) the exact-line figures were 10.1% (20.2%) over all and 12.5% (22.3%) on that half; the CrossVul found figures were the same as now. The same scorer gave 7.8% (18.3%) over all for commit 7a43cb1 of 2026-12-26. Repositories and rule authors are shared between the halves, so the unstudied half is a weaker test than data nobody had looked at.

**The test nobody had studied finds much less.** 219 CVEs published in 2026 in JavaScript/TypeScript, Python, PHP, Ruby, Java and Go, picked by a fixed rule and scanned one file at a time on 2026-12-30: a finding of the right kind within 3 lines of a changed line for 5.5% (14.2% with `--extra-tier`). Semgrep 1.190.0 on the same files: 6.4% with `p/default`, 7.3% with its full rules for these languages. These differences are within the margin of error. Of the fixed files, 7.8% were still flagged by Vörwatch (26.9% with `--extra-tier`), against 29.7% and 48.4% for Semgrep. A changed line only stands in for the flaw; no case was checked by hand.

A change on 2026-12-27 taught the JavaScript and Python followers many common request shapes. It moved the unseen sets very little: read one labelled file at a time, OpenSSF went from 16 to 18 of 221 CVEs on the exact line (40 to 42 with `--extra-tier`), and the CrossVul JavaScript row stayed the same.

False alarms are common too, and the newer rules raised some of them. On CASTLE, 9 of 100 clean programs were flagged (14 with `--extra-tier`; 17 and 22 on earlier 0.17.0 code). Of the patched CrossVul files in PHP, Ruby and JavaScript, 9.3% to 13.6% still had a finding (31.1% to 41.5% with `--extra-tier`; before the new rules 8.5% to 13.6% and 31.1% to 35.2%). Of the 218 patched OpenSSF trees, 12.4% had a finding in a file that had been labelled (48.6% with `--extra-tier`; before 11.0% and 33.0%). These were not checked by hand.

Before the last change, an AI model judged about 95% of the default code findings on projects the rules were not tuned on to be false. The weakest forms have since moved to the extra tier; this has not been judged again. Treat each one as a place to look, not as a confirmed hole.

For secrets: `vorwatch ci` also runs the second pass. Measured on the whole data folder of Samsung CredData (commit 0d706cd) on 2026-12-30, with a harness that calls the same two passes as `vorwatch ci`. Recall is the share of labelled secrets found; precision is the share of scored findings that are labelled secrets.

| CredData | Default: found | Default: precision | With `--extra-tier`: found | With `--extra-tier`: precision |
|---|--:|--:|--:|--:|
| All repositories | 32.7% | 98.1% | 46.7% | 84.6% |
| The half not used for development | 33.9% | 95.9% | 47.7% | 89.6% |

Secrets in test, example and document files that local scoring is very sure of are listed by default, ranked LOW, so expect more LOW findings there: on six public projects the secret findings went from 127 to 302, all of the new ones LOW. CredData counts made-up-looking test passwords as real, which favours this. High findings, which fail a build with `--fail-on HIGH`, did not change with this: 2.5% of the labelled secrets, at 95.5% precision. Folders more than 7 levels down are not read. Our own line-matching scorer; the data had been scored before, so this is not an independent test.

Tuned suites, held-out halves (Windows, Python 3.13), OWASP measured on 2026-12-29, Juliet on 2026-12-31. Score is true positive rate minus false positive rate, averaged over categories.

| Held-out half | Default | With `--extra-tier` |
|---|--:|--:|
| OWASP BenchmarkPython | 88.1 | 94.7 |
| OWASP BenchmarkJava | 87.5 | 87.5 |
| NIST Juliet Java | 80.0 | 94.0 |
| NIST Juliet C/C++ | 59.6 | 78.5 |
| NIST Juliet C# | 74.9 | 90.7 |

- The held-out half shares code templates with the development half, so these are not independent results.
- None of the tuned suites measures JavaScript, TypeScript, Go, PHP or Ruby.
- Some categories score badly. Path traversal is 48 on Juliet C/C++, and divide by zero, integer overflow and null dereference are 0 in the default tier on Juliet.

The kit is in [`benchmarks/`](benchmarks). Method and how to rerun: [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## Speed and progress

**Work in progress.** These figures are snapshots and will keep changing while we build and improve.

The secret search on our production server (arm64, 4 processors, 2027-01-01), old code 68f7f0d against 956841f:

| What | Before | After |
|---|--:|--:|
| Time to finish, limit lifted | 158.6 s | 43.9 s |
| Files searched in the daily check (60 second limit) | 1,263, stopped by the limit | 3,417, finished |
| Files searched inside archives | 3,290, stopped by the limit | 4,646, finished |

Two runs each, with identical findings. It looks for key words before it tries slower patterns, searches a file that is the same in several archives once, uses up to four processors on Linux and skips npm's download cache. A full `check --now` there took 169 s, one run.

Earlier figures, 2026-12-30. Time for one `check --now` on one server (Ubuntu 26.04, a made-up application folder, library folders as found, warm caches, shell tracing on):

| What | Before (ms) | After (ms) |
|---|--:|--:|
| Full check | 77,077 | 62,273 |
| Log audit, timed alone | 7,630 | 2,231 |
| Sign-in audit, timed alone | 5,417 | 3,690 |

Before an earlier fix, the full check had not finished after 270,000 ms in the CVE history step. `vorwatch cloud domain` took 1,090 ms for one domain. These older figures are single runs, taken before the latest review fixes. A first load test (2027-01-01, 2 CPUs) is in the same file. See [docs/SCAN-TIMES.md](docs/SCAN-TIMES.md).

Feature parity with the two tools we compare against: 50 rows green, 15 basic, 3 partial, 2 missing, of 70. See [docs/PARITY.md](docs/PARITY.md).

## Upgrade and uninstall

```bash
cd /usr/local/src/Vorwatch && sudo git pull && sudo bash install.sh   # answer N to keep your config
sudo vorwatch uninstall              # keeps settings and data
# or, instead:
sudo vorwatch uninstall --purge      # deletes them too
```

Run one of the two. After a plain uninstall the `vorwatch` command is gone; to delete the settings and data later, run `sudo bash bin/vorwatch uninstall --purge` in your Vorwatch folder (`/usr/local/src/Vorwatch`).

`--purge` deletes the files Vörwatch made in its data folders. Another user's own `~/.vorwatch` is kept, with a message. A data folder, or `/etc/vorwatch`, that also holds files of yours is kept, and it says so.

The npm package is `@vektormemory/vorwatch`. Check `npm view @vektormemory/vorwatch version` says 0.17.0 or later, then run `sudo npm install -g @vektormemory/vorwatch && sudo vorwatch-install`. To upgrade, run `sudo npm install -g @vektormemory/vorwatch@latest && sudo vorwatch-install` (answer N to keep your config). To delete the settings and data after a plain uninstall, run `sudo bash "$(npm root -g)/@vektormemory/vorwatch/bin/vorwatch" uninstall --purge` before removing the package. To remove it, run `sudo vorwatch uninstall`, then `sudo npm uninstall -g @vektormemory/vorwatch`.

## More

[Docs index](docs/README.md) · [Commands](docs/COMMANDS.md) · [Configuration](docs/CONFIG.md) · [Security](docs/SECURITY.md) · [Threat model](docs/THREAT-MODEL.md) · [Tracee](docs/TRACEE.md) · [Is it being hit?](docs/HITS.md) · [Block rules](docs/BLOCK.md) · [Changelog](CHANGELOG.md) · [Licence](LICENSE)

