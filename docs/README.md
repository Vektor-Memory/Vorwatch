# Vorwatch 0.17.0

Status: 0.17.0 is not yet released. These pages describe the 0.17.0 source tree.

Vorwatch watches a Linux server and tells you what looks wrong. It is free and open source (Apache 2.0). It is alert only: it never bans, blocks, fixes or deletes anything it watches. The one exception is off by default: a [block rule](BLOCK.md) you put into nginx, Apache or Caddy yourself with `vorwatch block`. Such a rule checks one place, the request line (default) or one header, never the body. One extra, off by default, can open a pull request with safer library versions when you tell it to (`vorwatch fix-pr`). It has no telemetry.

It runs from cron as a bash script with helper programs. It looks at files, ports, processes, logs, installed software, libraries, your application folders and server configuration.

It is not a certification, an audit or a penetration test.

## Requirements

- Linux with bash, coreutils, `ss`, `ps`, `curl`
- `python3` for library, application, posture and helper checks. Code rules need a Python at least as new as the code they read
- root, so it can see what other users run
- Optional, used if present: `docker`, `journalctl`, `fail2ban-client`, `chkrootkit` or `rkhunter`, `gitleaks`, `trivy`, `semgrep`
- Rust and cargo only if you build the dashboard

## Quick start

From the source folder:

```bash
sudo bash install.sh --defaults   # no questions, copies the example config
```

Edit `/etc/vorwatch/vorwatch.conf` and set one data folder, so your runs and cron use the same one:

```bash
VORWATCH_DIR="/var/lib/vorwatch"
```

Then:

```bash
sudo chown root:root /etc/vorwatch/vorwatch.conf   # root's cron only reads a config that root owns
sudo vorwatch cloud list      # what may be contacted; to block everything: sudo vorwatch cloud offline on
sudo vorwatch baseline        # record the current state as normal
sudo vorwatch check           # run every check once
sudo vorwatch report today    # read what it found
sudo vorwatch install         # cron job, every 15 minutes by default
sudo vorwatch status          # confirm it is set up
```

Look at what the first run records: the baseline treats what is already there as normal.

`sudo bash install.sh` without `--defaults` asks questions instead. Its last question offers to run `baseline` and `install` as root; answering yes also gives root the config.

After fixing something, run `sudo vorwatch check --now` and then `sudo vorwatch report`. A plain `check` repeats the daily scans only once a day.

Releases are published at https://github.com/Vektor-Memory/Vorwatch and as the npm package `@vektormemory/vorwatch` (then `sudo vorwatch-install`). Until 0.17.0 is released, those give an earlier version.

## Outside calls

**On by default.** These make calls during `check` or `report` with no setup:

| Lookup | Goes to | Sends |
|---|---|---|
| Vulnerabilities in system packages and libraries | api.osv.dev | names and versions |
| Known-exploited list | www.cisa.gov | nothing, a download |
| End-of-life dates | endoflife.date | product and Docker image names |
| Node releases | nodejs.org | nothing, a download |
| Threat blocklist | raw.githubusercontent.com | nothing, a download |

**On, but idle until you give a key or address:** email, webhook, AbuseIPDB, CrowdSec, trusted address ranges, Cloudflare edge and token checks, dashboard forwarding.

**Opt-in.** Every other outside service is off until `sudo vorwatch cloud on NAME`: chat and paging channels, cloud accounts, Cloudflare settings, certificate, domain and mail records, EPSS, Kubernetes, registry pull, signature checks, Fedora and Amazon Linux advisories, Maven Central, pull request comments, remote syslog, the live key check and anything that uses a model.

Also opt-in, without a switch of their own: matching findings with your web logs (`VORWATCH_HIT_LOGS`), block rules in nginx, Apache or Caddy (`VORWATCH_BLOCK=true`), personal data search (`vorwatch data`), extra-tier results (`--extra-tier`), active site checks (`VORWATCH_PROBE_ACTIVE=true`), and dashboard team sign-in and second factor.

Full list: [CLOUD-AND-PRIVACY.md](CLOUD-AND-PRIVACY.md).

## Not tried live

- Installed on one server (aarch64), where it runs from cron. `install.sh` and cron were also run in WSL. New-user runs were also made in Ubuntu 24.04 and Debian 12 containers (x86_64).
- The AWS API check has read a new, nearly empty account: the account-level reads, and in one region security groups, databases and audit trails; an organisation policy refused the regional reads elsewhere. The Azure API check has run without errors on an empty subscription, so its rules are untested on real resources. DigitalOcean answered every read on an account with no droplet, database or firewall. Hetzner refused the token, so nothing was read. The Google Cloud project at hand refused all four reads, so nothing was judged. The Cloudflare posture check has run against real zones. Domain checks were run live on one healthy domain only; certificate record (crt.sh) and model endpoint checks through `vorwatch cloud` have not been tried.
- Kubernetes checks have run live on a local kind cluster only.
- Backup checks were run with a real restic, borg and kopia on local repositories. Tarsnap was tried with stand-in programs only, remote repositories only as recorded in `parity/records` (SFTP and SSH, from a second container).
- Scheduled job checks were run with real systemd timers and cron on Ubuntu 24.04 in WSL only; the cron rules of Fedora and Alpine were tested on made-up logs. The check for databases and panels open to the internet has not been run on a server with a public address.
- Telegram and EPSS calls, VS Code on Linux and macOS, TLS and local-socket syslog have not been tried. Slack and email: one real test message each, sent with the helpers, not raised by `vorwatch check`. Gotify, Mattermost, Matrix, Zulip, Healthchecks and Uptime Kuma have been tested against local stand-in servers only.
- The GitHub Actions and GitLab templates have run on hosted runners; the Bitbucket, Azure, Jenkins and CircleCI templates have not.
- Tracee: a capture from a running Tracee was read on a hosted runner; it has not been tried on a long-running server.
- Not proven: merging results with the Trivy database, and installing Checkov with `vorwatch engines install`.
- Registry pull was tried on one public Docker Hub image. Sign-in to a registry was tried against mocks. Signature checks were tried with cosign 3.1.7 on Windows against public signed images and release files.
- Line notes on pull requests have been posted from a PC to a private test repository, not from inside GitHub Actions.
- The dashboard runs on Linux: a static aarch64 build is installed on one server.

## Limits

- It finds common signs and known problems, and will miss things.
- The first baseline accepts anything already compromised. Activity between runs can be missed. An attacker with root can edit Vorwatch and its records.
- Code results have two precision tiers. The default shows the higher-precision ones. The extra tier is always counted and is shown with `--extra-tier`; it finds more, with more false alarms. Without that option it does not fail the CI gate.
- Coverage for JavaScript, TypeScript, Go, PHP and Ruby is **basic**: expect missed problems. None of the benchmarks measures these languages.
- The rules were tuned on the benchmarks they are measured with, so those figures are not detection rates for your code. See [BENCHMARKS.md](BENCHMARKS.md).
- Severity, confidence and ranking are judgements, not measured rates.

## Uninstall

```bash
sudo vorwatch uninstall           # removes cron jobs and installed files; keeps settings and data
sudo vorwatch uninstall --purge   # also deletes settings and data
```

`--purge` only deletes a data folder whose name contains `vorwatch` and that Vorwatch made (it holds a `.vorwatch-data` file). Folders made by older versions are kept, with a message. Uninstall removes only the cron lines `vorwatch install` wrote for that program; other lines and other users' crontabs are left alone. For an npm install, also run `sudo npm uninstall -g @vektormemory/vorwatch`.

## More

[Commands](COMMANDS.md), [Configuration](CONFIG.md), [Cloud and privacy](CLOUD-AND-PRIVACY.md), [Dashboard](GUI.md), [MCP server](MCP.md), [Security](SECURITY.md), [Benchmarks](BENCHMARKS.md), [Add-on checks](CHECKS.md), [CI](CI.md), [Your own code rules](RULES.md), [Tracee](TRACEE.md), [Is it being hit?](HITS.md), [Block rules](BLOCK.md), [Feature parity](PARITY.md)
