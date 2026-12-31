# Commands

Most commands read `/etc/vorwatch/vorwatch.conf` first. `vorwatch help` prints the short list. Run them with `sudo` on a server, so they use the same data folder as root's cron job.

## CVE history, fix commands and VEX

```
vorwatch history [--json|--csv]   found and gone dates per CVE and package
vorwatch fix [CVE]                the upgrade command to copy; nothing is run
vorwatch vex openvex|cyclonedx    VEX document for other tools
```

The history starts with the first completed package check after this version. `gone` means a completed check no longer
finds it. `not_checked` means the latest run could not look. A command is printed only when a fixed version is known and
the package name and version are plain; Debian and Ubuntu system packages record no fixed version, so none is printed.

Each CVE is also marked `running` (a process had a file of the package loaded at the last check), `installed only` or
`not known`. `installed only` is said only for compiled system packages when every process could be read, which normally
needs the check to run as root. Interpreted libraries are `not known` unless a native part of them is loaded.

VEX status is `affected` for an open match, `under_investigation` when the latest check could not look, and otherwise
what you decided with `vorwatch triage` or in the dashboard. Not running never makes anything `not_affected`.
Entries that are gone are left out.

## Daily use

| Command | What it does |
|---|---|
| `vorwatch baseline` | Record ports, processes and file hashes as known good |
| `vorwatch check [--now]` | Run all checks, record alerts, send configured notices. Application, library, software, posture and file scans run once a day; `--now` runs them again, for use after a fix |
| (part of `check`) | Services still using a library that an update deleted or replaced, from `/proc/*/maps` (needs root, else "not checked"). Alert only, never urgent unless you add it, nothing is restarted. A waiting reboot is a hardening finding. Off with `VORWATCH_PROC_WATCH=false` |
| (part of `check`) | Run without root (and without sudo that needs no password), the checks that need it are named in one line at the end of `check` at a terminal, under Not Checked in `report` and in `status`: "skipped without root: firewall rules (nft, iptables, ufw), SSH server settings (sshd -T), ... (run: sudo vorwatch check)". The list is kept in `root-skipped.txt` in the data folder and removed by the next check as root. Where it is there, the report says "nothing found in what could be read without root" instead of "nothing found" |
| `vorwatch report [--range all\|today\|24h\|7d] [--json] [--email]` | Show results. `--email` sends instead of printing |
| `vorwatch status` | Is the monitor itself set up |
| `vorwatch install` | Add the cron jobs |
| `vorwatch uninstall [--purge]` | Remove the cron jobs and installed files; `--purge` also deletes settings and data |
| `vorwatch checks list\|add\|test\|enable\|disable\|run` | Your own checks, written as data ([CHECKS.md](CHECKS.md)) |
| `vorwatch doctor` | What this machine supports and what is skipped |
| `vorwatch projects` | Grade and merge gate for each project folder |
| `vorwatch version` / `vorwatch help` | Version and usage |

## Applications and software

| Command | What it does |
|---|---|
| `vorwatch app [--new] [--extra-tier]` | What in your apps can be reached here, and how to fix it. `--new` shows changes only |
| `vorwatch libs` | Check lockfiles and installed libraries against OSV.dev |
| `vorwatch libs --sbom FILE` | Check the packages of a CycloneDX JSON file against OSV.dev |
| `vorwatch fix-plan` | Print the lowest safe version and the command for each vulnerable library; runs nothing |
| `vorwatch fix-pr FOLDER [--repo OWNER/NAME [--open ID]] [--only NAME] [--major] [--host gitlab\|bitbucket\|gitea\|forgejo]` | Show those version bumps as a diff. With `--repo` the diff is made against the default branch on GitHub (or gitlab.com, Bitbucket Cloud, Gitea, Forgejo); `--open` with the plan id shown makes it a pull or merge request. Off until `vorwatch cloud on fix-pr` ([details](CLOUD-AND-PRIVACY.md#fix-pull-requests-off-by-default)) |
| `vorwatch software` | Check installed tools and Docker images against end-of-life dates |
| `vorwatch posture` | Server and container config, CI and git, risky dependencies, your sites, attack paths, a second secret pass, image and download integrity, and any cloud checks you switched on. Name-and-value secret guesses are in the extra tier (`vorwatch report --extra-tier`) |
| `vorwatch quantum` | Post-quantum readiness of SSH and your https sites. Information only |
| `vorwatch taint FOLDER... [--json] [--seconds N]` | Follow request input across files |
| `vorwatch data PATH... [--web FOLDER] [--min N] [--json] [--seconds N]` | Find personal data and card numbers in files: about 50 kinds of national, health, bank and device numbers, and named columns in CSV, JSON and SQL dumps. Reports file and kind, never values. Names and addresses inside running text are not read. The number types added in 0.17.0 are proven on made-up data only |
| `vorwatch image --pull IMAGE [--list] [--out F] [--platform OS/ARCH] [--dockerfile PATH]` | Fetch an image from a registry and scan it. Off until `vorwatch cloud on registry-pull`. Digests are checked; signatures are not. A remote registry cannot send the download to a loopback, private or metadata address (a registry on your own network may point back to itself) |
| `vorwatch verify image IMAGE` | cosign signature, with `--key` or `--identity` and `--issuer`. Needs cosign and `vorwatch cloud on signature-verify`. Without cosign the image is reported as not verified |
| `vorwatch verify release FILE` | The same, plus `--bundle B`, or `--signature S` with `--key`. Without cosign, a plain signature and public key are checked with openssl |
| `vorwatch image IMAGE.tar [--list] [--dockerfile PATH]` | Packages in an image made with `docker save`, or an OCI layout tar (tried on test files only). `--list` makes no outside call. Fedora and Amazon Linux advisories need `vorwatch cloud on rpm-advisories`. CentOS system packages are not checked |
| `vorwatch probe https://your-site` | Setup checks on a site listed in `VORWATCH_PROBE_SITES` |

## Server

| Command | What it does |
|---|---|
| `vorwatch iam` | Users, sudo rules, SSH keys, powerful groups. Also accounts nobody has used for 90 days, accounts without a password, authorised keys that are weak, old, without a name or without an account, and SSH sign-in without a second step. Reads files only. Settings come from `sshd_config` and its Include files, not from the running server |
| `vorwatch logins [--mask]` | SSH sign-ins in the log by account and address, and what is unusual: a new account or network, a password sign-in after failures spread over many addresses, a sudden rise in log lines or a log that went quiet. `--mask` shortens the addresses, for a copy you want to share |
| `vorwatch iam cloud FILE.json...` | Read exported cloud IAM files. Nothing is called |
| `vorwatch k8s files [FOLDER...]` / `vorwatch k8s live` | Check manifests, Terraform and Dockerfiles (in FOLDER, else the configured folders), or a cluster through your `kubectl` |
| `vorwatch rules test FILE.json` / `vorwatch rules run FILE.json FOLDER` | [Your own code rules](RULES.md): test them, then run them |
| `vorwatch hits [--log FILE] [--days N] [FINDINGS]` | Code findings whose route is being probed, from your own web access logs. Off until `VORWATCH_HIT_LOGS` is set ([setup and limits](HITS.md)) |
| `vorwatch block --route ROUTE --shape SHAPE [--in PLACE] [--for nginx\|fail2ban\|cloudflare\|modsecurity\|apache\|caddy]` | Print a rule for one route and one kind of attack. Nothing is changed ([how it works](BLOCK.md)) |
| `vorwatch block apply\|list\|enforce\|undo` | Try the rule in log-only mode, then block in nginx, Apache or Caddy (`--for`), and take it out. Off until `VORWATCH_BLOCK=true` |
| `vorwatch tracee [LOG]` | Detections in the event log of Aqua Tracee, if you installed and run it ([setup](TRACEE.md)) |
| `vorwatch runtime [SCAN...]` | Which programs listen, run as root, or run from deleted or temporary files |
| `vorwatch rules` | Show addresses with many matching log lines |
| `vorwatch rules --simulate FILE nginx\|ssh\|sudo` | Try the rules on an old log |
| `vorwatch rules --explain ADDRESS` | Show the counted lines |

## Results

| Command | What it does |
|---|---|
| `vorwatch triage [SCAN...] [--json] [--top N] [--fail-on SEV]` | One ranked list. With no file, uses the latest results |
| `vorwatch triage ignore ID --days N --reason "why"` | Set a finding aside for a time |
| `vorwatch triage false-alarm ID --reason "why" [--report FILE]` | Mark a false alarm. With `--report`, also write a redacted file you can send yourself. Nothing is uploaded |
| `vorwatch triage decide ID ECOSYSTEM:NAME STATE [--version V] [--justification J] --detail TEXT [--expires YYYY-MM-DD]` | Record a judgement (`not_affected`, `false_positive`, `resolved`, `accepted`, `in_triage`, `exploitable`). The package is written as in `vorwatch history`, such as `npm:lodash` or `PyPI:flask`. `not_affected` needs `--justification` (run it without one to see the choices); `accepted` needs `--expires`, at most a year ahead |
| `vorwatch triage import-vex VEX.cdx.json` | Import VEX decisions |
| `vorwatch confirm [SCAN...] [--yes]` | Does a finding's address answer? Listed loopback sites only; `--yes` makes the requests |
| `vorwatch opinion FILE [--number N] [--out F] [--dry-run]` | Your model's second opinion and patch, to a new file, never applied. Off until `vorwatch cloud on ai` (and `ai-remote` for a model on another machine); `--dry-run` prints what would be sent |
| `vorwatch evidence [SCAN...] [--format text\|md\|html] [--out F]` | Evidence report: summary, actions, findings, what was not checked, accepted risks |
| `vorwatch evidence bundle [--out NEW_FOLDER] [--no-sbom]` | Action plan CSV (POA&M style), vulnerability handling log, SBOM, incident report template and a CIS, PCI DSS, CRA and DORA topic map. Helps gather evidence; shows no compliance. Exit 2 when something was not checked |
| `vorwatch attest ARTIFACT [--source FOLDER] [--builder ID] [--build-type URI] [--out F] [--sign --key K]` | in-toto statement with SLSA provenance fields, written after the build (claims no SLSA level). Signed only with your installed cosign and your key, with no transparency-log upload |
| `vorwatch slim [--all] [--json]` | Debian and Ubuntu: installed packages nothing depends on and no process uses. Suggestions only; nothing is removed. Run with sudo to see every process |
| `vorwatch schedule add\|list\|test\|pause\|resume\|remove\|next` | Send the report daily, weekly, monthly, quarterly or by cron: email, Slack, Telegram, webhook or a folder |
| `vorwatch import-strix RESULTS [--out F]` | Read Strix results as Vorwatch findings |
| `vorwatch sbom [--out FILE] [--licences FILE] [--format cyclonedx\|spdx] [--image IMAGE.tar] [--online]` | CycloneDX 1.5 or SPDX 2.3 bill of materials and licences, of this machine or of a saved image. Both files are written over; the licence list goes to `licences.txt` beside the SBOM unless `--licences` names one. `--online` looks up missing licences (switch `licences`). An installed Trivy adds the packages and licences it sees, marked as its own. `libs` and `image` also take its advisories, only from a database Trivy already has |
| `vorwatch sarif FILE... [--base FOLDER] [--fail-on HIGH\|MEDIUM\|LOW]` | Convert findings to SARIF (writes to standard output) |
| `vorwatch pr-comment FILE.sarif [--changed FILE] [--max N]` | Print pull-request comment text from SARIF. Posts nothing |
| `vorwatch export json [FILE...]` / `vorwatch export syslog [FILE...]` | JSON lines, or send to syslog |
| `vorwatch export junit [FILE...]` | One JUnit XML report, written to standard output: each finding or alert is a failed test, a check that could not run is an error |
| `vorwatch export asff [FILE...] --account-id ID --region NAME` | AWS Security Hub findings (ASFF), as a JSON array on standard output; nothing is sent. The account id and region may come from `AWS_ACCOUNT_ID` and `AWS_REGION` instead. AWS takes at most 100 findings per import call. Not validated against AWS |
| `vorwatch html [FILE] [--range R]` | One web page of the report (default range `24h`, unlike `report`). `FILE` is the output (default `vorwatch-report.html`) and is written over |
| `vorwatch inventory add SERVER sbom.cdx.json` | Store a server's SBOM |
| `vorwatch inventory where NAME [--below V\|--version V]` | Where a library is used |
| `vorwatch inventory policy RULES.json` | Check your own package rules |
| `vorwatch inventory trend record SERVER LIBS_FINDINGS` / `trend show [SERVER]` | Progress over time. `LIBS_FINDINGS` is a library scan, such as `libs-findings.txt` in the data folder; other scans are refused |

A verdict (`ignore`, `false-alarm`, or `decide` with a `v...` id) on a code or file finding is saved with the flagged statement and the function around it (outside a function: the code outside every function; other file types: the whole file). Edits elsewhere in the file do not bring the finding back. A change to the statement or that scope, a copy of the statement in the same scope, a renamed file, or a source file that cannot be read does. Python, and languages with braces, are read by function. The dashboard cannot check this: it sets such a finding aside only while the file is unchanged (verdicts in the default decisions file), and otherwise lists it as open. Verdicts saved earlier, ones saved from the dashboard, and ones for a finding with no source line still match by id, which changes when the line moves. If the list was made with `--base`, give the same `--base` when recording.

## Several servers

| Command | What it does |
|---|---|
| `vorwatch fleet [FILE]` | Ask each server in `/etc/vorwatch/fleet.conf` over SSH keys |
| `vorwatch fleet pull FOLDER` | Fetch each listed server's report over SSH keys. Each server gets `VORWATCH_FLEET_TIMEOUT` seconds (300); one that fails is shown by `fleet view` as not current. To sign and limit the key, on the server use `authorized_keys`: `restrict,command="VORWATCH_FLEET_KEY_FILE=/etc/vorwatch/fleet.key vorwatch fleet export - --name web1"` |
| `vorwatch fleet export OUTFILE [--name NAME]` | Write one server's findings (application, library, software, posture and attack paths) to a file you move yourself. A fixed finding stays in it until the next daily scan; `vorwatch check --now` scans again at once |
| `vorwatch fleet view FOLDER [--json]` | Read the exported files; each must be named `NAME.json`, matching its `--name`. Set `VORWATCH_FLEET_KEY_FILE` to sign and verify them; `FOLDER/keys/NAME.key` is used instead for that server. A report older than `VORWATCH_FLEET_STALE_HOURS` (36) is noted (the dashboard always uses 36) |

## Model review of code (off until you turn it on)

Your own model reads your code. Turn it on with `vorwatch cloud on ai-code`; a model on another machine also needs `vorwatch cloud on ai-code-remote`.

| Command | What it does |
|---|---|
| `vorwatch ai-scan FOLDER` | List what would be sent, to whom, and the estimated cost. Sends nothing |
| `vorwatch ai-scan FOLDER --show FILE` | Print the exact text that would be sent for one file. Sends nothing |
| `vorwatch ai-scan FOLDER --send [--max-files N] [--max-usd X] [--json]` | Send it. At most 20 files and USD 1.00 a run unless you say otherwise |

- Address, model and key: `VORWATCH_AI_URL` (OpenAI-compatible, default on this machine), `VORWATCH_AI_MODEL`, `VORWATCH_AI_KEY`.
- Results are a separate tier in `ai-findings.json`. They raise no alerts and are not in `report`, `triage` or SARIF. Check each one.
- Only line numbers and CWE numbers are taken from a reply. No text or command from the model is shown or run.
- Code can contain text meant to mislead a model. It may hide a finding this way. The other checks are not affected.
- Replies are kept in `ai-cache.json`, so an unchanged file is not sent again.
- Not read: test, build and dependency folders, hidden files, files over 200 KB, and the later part of very long files.
- To see that `cloud explain`, `ai-scan` and `opinion` work with your model, run `python3 parity/model_check.py` from a git copy. It sends only small made-up samples, and says `skipped` when no model or key is set. It does not measure how good the model is.

## Verify downloads (no outside calls)

```
vorwatch verify sha256 FILE EXPECTED_HEX
vorwatch verify sums SHA256SUMS                (file names in it are read from the folder of SHA256SUMS, not the current one)
vorwatch verify gpg FILE SIGNATURE KEYRING FINGERPRINT
vorwatch verify ssh FILE SIGNATURE ALLOWED_SIGNERS IDENTITY [NAMESPACE]
vorwatch verify key FILE SIGNATURE PUBLIC_KEY.pem
vorwatch verify watch LIST.json
```

## Setup and CI

| Command | What it does |
|---|---|
| `vorwatch onboard [--out FOLDER] [--budget SECONDS]` | Find your apps, write a config to review, run a first scan |
| `vorwatch ci [FOLDER] [--out DIR] [--fail-on SEV] [--online-libs]` | Scan a repository in CI and write SARIF and GitLab reports |
| `vorwatch ci --setup github\|gitlab [FOLDER]` | Add the CI job and helpers to a repository |
| `vorwatch ci --changed [--since REF]` | Scan only changed files |
| `vorwatch ci --write-baseline F` / `--baseline F` | Record today's problems, then report only new ones |
| `vorwatch ci --sbom` | Also write an SBOM and a VEX file (CycloneDX 1.5) |
| `vorwatch ci --staged [FOLDER]` | What the hook runs: secrets in the lines being committed |
| `vorwatch ci --comment` | Pull or merge request summary with your token in `VORWATCH_COMMENT_TOKEN`; only earlier comments by `VORWATCH_COMMENT_USER` are updated (on GitHub the default is `github-actions[bot]`; set it for another token, and set it on GitLab); off unless given (switch `pr-comment`) |
| `vorwatch ci --install-hook [FOLDER]` | Git pre-commit hook that stops added secrets |
| `vorwatch notify --test` | Test every chat and ticket channel that is set up (Slack, Telegram, the second webhook and the ones below) |
| `vorwatch-notify-more --test` | Test the signed webhook and Google Chat; check Jira and GitHub without creating a ticket |
| `vorwatch-notify-chat --test` | Test Discord, Teams, ntfy, PagerDuty, Gotify, Mattermost, Matrix and Zulip, and send a success ping to Healthchecks and Uptime Kuma |

## Backup health (off by default)

```
vorwatch backup                       check the backups you listed, now
vorwatch backup show                  the saved result of the last check
vorwatch backup test-restore NAME [--files N | --file /full/path]
```

Vorwatch makes no backups. It checks the ones your own tool makes, and it never changes, prunes or deletes one. List them in
`/etc/vorwatch/backups.json` (owned by root, `chmod 600`). For the scheduled check also set `VORWATCH_BACKUP_CHECKS=true`.

```json
{"max_age_hours": 26, "backups": [
  {"name": "nightly", "tool": "restic", "repository": "/mnt/usb/restic", "password_file": "/root/.restic",
   "paths": ["/etc", "/srv"], "key_copy_elsewhere": true},
  {"name": "offsite", "tool": "tarsnap", "key_file": "/root/tarsnap-write.key", "marker": "/var/lib/backup/tarsnap.ok"},
  {"name": "database", "tool": "folder", "path": "/var/backups/db", "min_size_bytes": 1000},
  {"name": "other", "tool": "marker", "path": "/var/lib/backup/other.ok"}]}
```

| Tool | What is checked |
|---|---|
| `restic` | Age and size drop for this host name, per list of backed-up folders (restic records no unread files in a snapshot, so those are not seen; a source told apart only by tag or user is not), each path in `paths` looked up in the backup, password file, delete access, same disk, files with secret names (local repositories) |
| `rustic` | The same, read with the `restic` program, which must be installed. Not tried on a repository rustic wrote |
| `tarsnap` | Key file, whether the key can delete, age, paths named on the archive's command line |
| `borg` | Age, password file, delete access, encryption off. Paths are not checked. For a remote repository, `ssh_key_file` and `known_hosts_file` name the key and host list ssh uses |
| `kopia` | Needs `config_file` (kopia already connected) and `password_file`. Age, size drop and unread files for this host name, per source (user and folder; a retired source is reported while its snapshots are kept), each path against the backed-up folders (excludes not looked at), delete access. `rclone` and external-ssh storage are not read. Tried with stand-in programs only, never with kopia itself |
| `folder` | Any other tool: age and size of the newest file, who can read it, same disk |
| `marker` | Any other tool: age of a file your job touches after a good run |

- **No commands in the file.** A setting that is not in the table's tools, such as `command`, is refused. Only the installed
  `restic`, `borg`, `kopia`, `tarsnap` or `tarsnap-keymgmt` is started, with fixed read-only arguments, and only if other accounts cannot change it.
  A restic `env_file` may hold sign-in values such as `AWS_SECRET_ACCESS_KEY`; names that would run a program are ignored.
- **Another machine is asked only after** `vorwatch cloud on backup-read`. `rclone:` repositories are not supported: use a marker file.
- **Append only is not proven.** Nothing is deleted to find out. A local folder this server can write counts as deletable; for a
  remote repository, `"append_only": true` records your word.
- **A Tarsnap key that can only write** is the safer choice, but it cannot list archives, so name a `marker` file for the age.
- **What a check cannot tell** is listed as not known, never as good. A tool that fails leaves the backup as UNKNOWN.
- **Alerts** start with `BACKUP-WATCH:` and are raised once per problem, for HIGH and MEDIUM. Add that text to `VORWATCH_URGENT_ALSO` for email at once.
- **`test-restore`** runs only when you type it (restic and tarsnap). It restores up to 20 files of 5 MB or less into a new private
  temporary folder, compares them with the live files, and deletes that folder. A live file that changed since the backup is
  compared by size only. Tarsnap needs `--file`, a key that can read, and charges for the download.

restic 0.20.0 was run for real on a local repository. borg 1.2.8 was run for real on local repositories and over SSH to a throwaway server on the same machine (not OpenSSH sshd, not a second machine), kopia 0.23.1 on a local repository, Tarsnap with stand-in programs only. Kopia writes to its own cache folder while it lists.

## Scheduled jobs (off by default)

`vorwatch jobs` checks only the jobs you list in `/etc/vorwatch/jobs.json` (owned by root, not writable by others). For the scheduled check
also set `VORWATCH_JOB_CHECKS=true`. No job is started, stopped or changed, and no command can be written in that file.

```json
{"max_age_hours": 26, "jobs": [
  {"name": "nightly report", "timer": "report.timer"},
  {"name": "cleanup", "cron": "/usr/local/bin/cleanup.sh", "user": "root"},
  {"name": "log rotation", "cron": "/etc/cron.daily/logrotate"},
  {"name": "sync", "marker": "/var/lib/sync/last-ok", "max_age_hours": 2}]}
```

| Entry | What is reported |
|---|---|
| `timer` | The timer is missing, masked, stopped or has no next run; its last run failed, hangs, or is older than `max_age_hours` |
| `cron` | The line is gone or commented out; cron is not running; the job did not start when it was last due; a failed run, where the log names it. On Debian and Ubuntu also files in `/etc/cron.d` that cron passes over (a dot in the name, wrong owner or mode, no line end) |
| `cron` with a script in `/etc/cron.daily`, `hourly`, `weekly` or `monthly` | The script is missing, not executable, or has a name that is passed over; the folder was not run |
| `marker` | The file your job touches after a good run is missing or older than `max_age_hours`. Can be added to a timer or cron entry |

- **Most cron logs name the start of a job, not how it ended.** End the job's line with `&& touch /var/lib/myjob/last-ok` and name that file as `marker` to be sure.
- A job that was due before the server started is not called missed.
- What cannot be judged, such as a log that does not reach back far enough, is said, never counted as good.
- Alerts start with `JOB-WATCH:`. A problem is told once, and again only after it was gone for a day.

## Databases and admin panels open to the internet

`sudo vorwatch exposed` names the databases and admin panels that listen beyond this machine and that its firewall lets in from anywhere.
`check` runs it too (`VORWATCH_EXPOSURE=false` turns it off) and alerts with `EXPOSURE-WATCH:`, also on the first run. Nothing is contacted: it reads
`ss`, `ufw`, `iptables`, `nft`, `ip` and `docker inspect` on this server.

- Known by program, Docker image or usual port: PostgreSQL, MySQL and MariaDB, Redis and Valkey, MongoDB, Elasticsearch and OpenSearch, memcached, the Docker API,
  phpMyAdmin, Adminer, pgAdmin, mongo-express, Grafana, Jenkins. phpMyAdmin and Adminer are also found as files in the web folders under `/var/www`, `/srv/www` and `/usr/share/nginx/html`.
- Docker's published ports go around ufw, so they are judged by the `DOCKER-USER` rules instead.
- On a server with no public IPv4 address of its own (behind a router or a cloud provider's address) the command lists the finding one level lower, and `check` raises no alert by name.
- Not seen: a firewall in front of the server, and a panel that listens on 127.0.0.1 behind a reverse proxy. nftables chains, sets and maps and firewalld rich rules
  are followed; where a rule cannot be worked out, the port is listed as not checked.

## Outside calls

| Command | What it does |
|---|---|
| `vorwatch cloud list [--json]` | Every outside service, its switch, what is sent |
| `vorwatch cloud on SERVICE` / `off SERVICE` | Change one switch (needs write access to `/etc/vorwatch`) |
| `vorwatch cloud offline on\|off` | Block or allow all outside calls (needs write access to `/etc/vorwatch`) |
| `vorwatch cloud ledger [--json]` | Calls that were recorded |
| `vorwatch keycheck [--dry-run]` | Ask each found key's own provider whether it still works. Off until `cloud on key-check`; `--dry-run` sends nothing |
| `vorwatch cloud cloudflare\|ct\|dns` | Check Cloudflare settings, certificate records, mail records. The Cloudflare token needs read permissions for Zone, Zone Settings, DNS, SSL and Certificates, Zone WAF and Bot Management |
| `vorwatch cloud dkim` | Check DKIM keys (switch `dns-mail`) |
| `vorwatch cloud domain` | Check your domains: end of registration (switch `domain-rdap`); aliases and name servers that lead nowhere, CAA, DNSSEC (switch `domain-dns`; when the DS or DNSKEY answer cannot be used (timeout, SERVFAIL, no EDNS record, DO bit removed by the resolver, no records and no SOA) it says "DNSSEC could not be read for DOMAIN: REASON" and gives no reading). Optional: end dates over WHOIS where the registry has no RDAP (`domain-whois`); one HTTP request to your own names that lead to GitHub Pages or S3, to see whether the service says nothing is set up there, and, with `VORWATCH_SITE_PROOF`, whether an answering site at a hosting service is yours (`domain-web`) |
| `vorwatch cloud firewall hetzner\|digitalocean` | Read your cloud firewall rules |
| `vorwatch cloud aws\|azure\|gcp` | Read-only checks through your own cloud CLI |
| `vorwatch cloud api aws\|azure\|gcp\|hetzner\|digitalocean` | Read-only account checks over the provider's API with your read-only key (switches `aws-api`, `azure-api`, `gcp-api`, `hetzner-account`, `do-account`; off by default). The AWS, Azure, Google Cloud and DigitalOcean APIs have connected live; Hetzner refused the token tried ([what has not been tried](README.md#not-tried-live)) |
| `vorwatch cloud explain FINDINGS [--number N] [--dry-run]` | Ask your own model about one finding, redacted |

## Line notes and active checks

| Command | What it does |
|---|---|
| `vorwatch ci --annotate` | The `--comment` summary plus notes on added lines (20 at most), with `VORWATCH_COMMENT_TOKEN`; switch `pr-comment`. On GitLab the token needs the `api` scope. Tried from a PC against a private test repository, not inside GitHub Actions; GitLab not tried |
| `VORWATCH_PROBE_ACTIVE=true` | `posture` also sends GET-only questions to your `VORWATCH_PROBE_URLS` sites (loopback only): open redirect, CORS, unescaped echo, debug pages. An app that changes data on GET would still do so |

## Other scanners (`vorwatch engines`)

`vorwatch engines` lists Trivy, Hadolint, Checkov, Gitleaks, Semgrep and Opengrep: which are installed, each licence, and the makers' install page. None is installed unless you ask, and none of their rules are shipped.

`vorwatch engines install [name...] [--yes]` downloads Trivy, Hadolint, Gitleaks, gosec, Opengrep and/or Checkov (Linux amd64 and arm64; no name means all six). It first lists version, size, licence and source, then asks; `--yes` answers for scripts. Offline mode blocks it, and each download is recorded in the outside-call record.

- Versions and SHA-256 checksums are pinned. A download that does not match is not installed.
- They go to `VORWATCH_ENGINES_DIR` (default `~/.vorwatch/engines`, or under `VORWATCH_DIR`) and are used from there unless the command is already on `PATH`. A folder or program other users can change is not used.
- Checkov goes into its own Python venv (needs Python 3.10+ and `venv`). Its wheel is checked; the dependencies pip adds are not pinned.
- gosec still needs Go and `VORWATCH_GOSEC_ON=true`. Opengrep still needs your own rules. Semgrep is not offered.
- Run it as the same user that runs Vorwatch, or set `VORWATCH_ENGINES_DIR` for both.

- Trivy, Hadolint and Checkov add Dockerfile and Terraform results to `check` and `ci`. Gitleaks, Trivy (secrets) and Semgrep or Opengrep add results to `app`.
- Their results name the engine and rule id, and are theirs, not Vorwatch rules. A result matching one of ours is noted on ours.
- Semgrep and Opengrep run only with your own local rules (`VORWATCH_SEMGREP_CONFIG`). Rules from the Semgrep registry have their own licence, which forbids passing them on.
- Rule ids are shown as written in your rule file, without the folder path Semgrep and Opengrep put in front.
- Tried on Windows with Trivy 0.77.0, Hadolint 2.17.0, Checkov 3.4.16, Gitleaks 8.30.1, Semgrep 1.190.0 and Opengrep 2.2.0.
- Not yet proven: `engines install` for Checkov, and merging results with the Trivy database.
- Licences: Trivy and Checkov Apache-2.0, Hadolint GPL-3.0, Gitleaks MIT, Semgrep and Opengrep engines LGPL-2.1.

## New software, API checks, rule explanations

- `vorwatch agents [mcp|listen] [--root DIR]`: risky MCP settings (shell or download-and-run commands, tools approved in advance, npx packages with no exact version, authentication switched off, broad file access, plain-text secrets with values hidden, plain http, file permissions) and known AI agent programs listening on every interface, a public or a local network address. Read from this machine only; nothing is connected to, so firewalls and passwords are not tested. Also runs in `check` (`VORWATCH_AGENT_WATCH=false` turns it off): the first run records what is there, later runs alert on new findings; alerts only.
- `vorwatch newthings [--list]`: packages, editor extensions, MCP servers and skills new since last time. Also runs in `check`; alerts only.
- `vorwatch api-check [--list]`: GET-only checks from your own OpenAPI file, against this machine or hosts you list. Off until `VORWATCH_API_CHECK=true`.
- `vorwatch explain [RULE]`: a code rule with a bad and a fixed example.
- `vorwatch posture` also reports known malware in editor extensions, GitHub Actions and requirements files.
- Code rules skip vendored and generated files (and `VORWATCH_EXCLUDE`); the results name them.

## Deep secrets, reachability, Go programs (opt-in)

None of these run in the scheduled check.

- `vorwatch deep-secrets history REPO` or `image TAR` (`--all`, `--json`; `VORWATCH_DEEP_SECONDS`, `VORWATCH_DEEP_MB`). Exit 0 nothing found, 1 found, 2 error, 3 incomplete. Binary files and files over 1 MB are skipped, merge commits are compared with their first parent, commit messages are not searched.
- `vorwatch reach` runs the library scan and adds `imported`, `not seen` or `unknown` to each finding; none is removed. Where the libraries are not on this machine, Java and Ruby are judged by direct imports only (Java is mostly unknown), and Go and Rust advisories that list functions are compared by name. A Rust crate with no import found is unknown.
- `vorwatch reach` also follows calls through the installed libraries, packages used by other packages included. They are read from a virtual environment or `node_modules` (Python, JavaScript/TypeScript), the Go module cache, the cargo registry, the gem folders, the Maven and Gradle caches, or `vendor`. Java libraries are read as the compiled classes in their jar files. `called` means a chain of calls leads into an affected function, and the chain is printed. `possible call path` means a step matches by method name only. `no call path found` means none, not even by name. An import that runs the function counts as a call. Nothing is imported or run.
- Most advisories list no functions. Counted in the OSV.dev files on 2026-12-27: Go vulnerability database 1133 of 4976, RustSec 363 of 1645. GitHub advisories: none of 5101 for Go, 1558 for Rust, 1171 for Ruby and 7269 for Java. npm and PyPI almost never (none of 486 checked). `vorwatch cloud on fix-commits` lets `reach` fetch the fix commit an advisory names from github.com and compare by the functions it changes; a commit may change more than the weak function, and the detail says how many. When an advisory names no commit, one named by its CVE or PYSEC record in OSV.dev is read; it can show a call path but not rule one out. In a count on 2026-12-29 over old versions of popular packages, this gave a commit link to 7 of 22 PyPI GitHub advisories without one, 1 of 55 for Ruby and none for npm or Maven; how many then yield a function was not measured. `VORWATCH_FIX_DIR` names a folder of patches to read instead. Checked on 2026-12-27 on 205 GitHub advisories for 40 old versions of popular packages: 130 gave functions of the installed version. The rest named no commit, changed native code or data, or were fixed only in a rewritten version; these stay unknown.
- Limits by language. Go: files for Linux only, and calls inside the standard library are not followed. Rust: types are worked out from what is written, not as the compiler does, so many methods are only `possible`. Ruby: a method on an unknown object is only `possible`; haml and slim pages are not read. Java: `.java` files of your own only, and objects a framework makes from its settings are not followed. When a fix adds a new public function, a missing path is called unknown, as callers may have to change.
- Checked on 2026-12-27 with 54 small uses of 27 real Go, Rust, Ruby and Java libraries, answers written down first. Of 27 that reach the weak function, 20 were `called`, 4 possible, 2 unknown and 1 wrongly had no path (corrected since). Of 27 that do not, 1 was `called`, 8 possible, 5 unknown and 13 had no path.
- Not followed: names computed at run time, compiled extensions, code made from strings. Where they matter, the answer is unknown and says why. `VORWATCH_REACH_SECONDS` limits the time for one project (60).
- `vorwatch-osvdb sync --dir DIR npm PyPI`, then `VORWATCH_OSV_DB=DIR`, looks libraries up offline; the full OSV download is not yet tried.
- `vorwatch gobin [PATH...]` checks module versions built into Go programs against OSV.dev; `--list` prints them and asks nothing.

## Tickets, lock files, your own flow records

- `vorwatch send defectdojo FILE.sarif [--dry-run] [--create] [--close-old]` uploads findings to your DefectDojo. Repeats go into the same test. `--create` lets DefectDojo make a missing product, engagement or test; `--close-old` closes findings the file no longer has and is refused for an incomplete scan. Tested against a local stand-in only, not a real DefectDojo.
- `vorwatch send issues FILE.sarif [--dry-run] [--min HIGH|MEDIUM|LOW] [--max N] [--allow-public OWNER/NAME]` files GitHub issues, one for each rule and file. HIGH only and 5 new ones a run unless you say otherwise (50 at most). Tested against a local stand-in only, not GitHub. Make the file with `vorwatch taint FOLDER > found.txt; vorwatch sarif found.txt > found.sarif`, or use the SARIF file of `vorwatch ci`. Both need `vorwatch cloud on` first ([what is sent](CLOUD-AND-PRIVACY.md)).
- `vorwatch send splunk|elastic FILE.sarif [--dry-run]` sends events to your Splunk HTTP Event Collector, or documents to your Elasticsearch. `vorwatch send datadog FILE.sarif [--min HIGH|MEDIUM|LOW]` posts one summary event. Each is off until `vorwatch cloud on`. Tested against local stand-ins only.
- `vorwatch send sonarqube FILE.sarif --out REPORT.json` writes SonarQube's generic issue import file (`sonar.externalIssuesReportPaths`). No network. Not tried on a real SonarQube.
- `vorwatch ticket-close [--dry-run] [--comment-only]` closes Jira or GitHub library tickets whose finding a complete scan no longer reports. Library tickets only, up to 1000 open, 20 a run. A package still listed with the same advisory at another version keeps its ticket open; Jira transitions such as "Won't Do" are not used. Run on live GitHub Issues, and on Jira Cloud with made-up scan data; Jira Data Center not tried.
- `renv.lock` is checked against OSV.dev. `cpanfile.snapshot` is checked against the CPAN Security Advisory database when the `cpan-advisories` service is on, or when `VORWATCH_CPANSA_FILE` names your own copy. `Podfile.lock`: no open source lists advisories by pod name, so with the `cocoapods-specs` service on, public pods are matched by the repository and tag in their podspec against GitHub's Swift advisories and the CVE records of OSV.dev (both CC-BY 4.0). Pods from local folders, pods shipped only as a binary and advisories that name no repository are not seen, so no pod is reported as clear. OSV.dev has no record of `AFNetworking` CVE-2015-3996; with the `nvd-pods` service also on, each pod's repository name is looked up in NVD (public domain data; this product uses the NVD API but is not endorsed or certified by the NVD) and matched where the product is named as the repository and the vendor as its owner or the product. Libraries NVD names otherwise are missed, and a library of the same name from such a vendor would be reported wrongly. With the service off, or offline, pods are listed as not checked. For libcurl, protobuf, SQLCipher, libavif, mbed TLS, zstd and xz the NVD name is used instead of the repository name. With no `cpanfile.snapshot` or `Podfile.lock`, only exact versions are matched: `== 1.2` in a `cpanfile` (the module is taken as the distribution of the same name), and `pod 'Name', '1.2.3'` from the public pod repository in a `Podfile`. Everything else there is listed as not checked.
- `vorwatch ticket-close [--dry-run] [--comment-only]` closes Jira or GitHub library tickets whose finding a complete scan no longer reports. Library tickets only, first 100 open, 20 a run. Run on live GitHub Issues, and on Jira Cloud with made-up scan data; Jira Data Center not tried.
- `renv.lock` is checked against OSV.dev. `cpanfile.snapshot` is checked against the CPAN Security Advisory database when the `cpan-advisories` service is on, or when `VORWATCH_CPANSA_FILE` names your own copy. `Podfile.lock`: no open source lists advisories by pod name, so with the `cocoapods-specs` service on, public pods are matched by the repository and tag in their podspec against GitHub's Swift advisories and the CVE records of OSV.dev (both CC-BY 4.0). Pods from local folders, pods shipped only as a binary and advisories that name no repository are not seen, so no pod is reported as clear. OSV.dev has no record of `AFNetworking` CVE-2015-3996; with the `nvd-pods` service also on, each pod's repository name is looked up in NVD (public domain data; this product uses the NVD API but is not endorsed or certified by the NVD) and matched where the product is named as the repository and the vendor as its owner or the product. Libraries NVD names otherwise are missed, and a library of the same name from such a vendor would be reported wrongly. With the service off, or offline, pods are listed as not checked. For libcurl, protobuf, SQLCipher, libavif, mbed TLS, zstd and xz the NVD name is used instead of the repository name. With no `cpanfile.snapshot` or `Podfile.lock`, exact versions are matched: `== 1.2` in a `cpanfile` (the module is taken as the distribution of the same name), and `pod 'Name', '1.2.3'` from the public pod repository in a `Podfile`. Everything else there is listed as not checked. A range is also compared with every released version it allows, and an advisory is reported only when it covers all of them; the pod or module stays not checked. A name map matches React Native's copies of boost, glog, fmt, folly and double-conversion, and `libdav1d`, `sqlite3` and `OpenSSL-Universal` 3.x, to their upstream repository.
- Libraries copied into a project are looked up too, by the version the copy states about itself: C headers of zlib, libpng, expat, curl, lz4, cJSON, SQLite, Oniguruma, Lua, libxml2, libssh2, c-ares, nghttp2, libavif, libwebp, libarchive and Mbed TLS, and the first lines of 14 browser libraries (jQuery, Bootstrap, AngularJS, Vue and others). The C ones are compared with the CVE records OSV.dev ties to their repository. A fix patched in by hand is not seen, so such a copy is still reported; a copy with its version line removed is not found. Offline, C copies are listed as not checked.
- `vorwatch triage import-vex` also reads OpenVEX.
- `vorwatch userflow RECORDS.json FOLDER` adds your sources, sinks and sanitisers for Python, JavaScript/TypeScript, Go, Ruby and PHP. `vorwatch userflow check RECORDS.json` checks the file.
- `vorwatch userflow test RECORDS.json` runs the marked examples in the file ([rule tests and propagators](RULES.md)).
- A `vorwatch:ignore reason` comment sets aside one code finding in `app`, `rules run` and `userflow`. A reason is required and secrets are never ignored. Ignored findings are counted and listed; SARIF made from that output marks them as suppressed. `VORWATCH_IGNORE_COMMENTS=false` turns the comments off; the server monitor (`vorwatch check`) and the CI gate (`vorwatch ci`) disregard them unless it is `true`, and the gate always does in a pull or merge request. A file with lone carriage returns or line separators has its comments refused. In a pull or merge request the gate also disregards a "generated" comment at the top of a file unless the base branch copy already has it, and it names every changed code file that the code rules leave out (test, build or vendored folders, generated or test file names).
