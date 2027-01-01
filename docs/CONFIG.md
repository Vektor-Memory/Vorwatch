# Configuration

File: `/etc/vorwatch/vorwatch.conf` (another path: `VORWATCH_CONFIG`). It is run as shell code, so it is only used if it belongs to root or to you and is not writable by everyone. Keep it mode 600: it can hold keys. Unset values use the default. The main settings are below; `vorwatch.conf.example` and `vorwatch help` list more.

## Core

| Setting | Default | Meaning |
|---|---|---|
| `VORWATCH_DIR` | `~/.vorwatch` | Data folder |
| `VORWATCH_CRON_SCHEDULE` | `*/15 * * * *` | How often `check` runs |
| `VORWATCH_CRITICAL_FILES` | built in list | Files to hash |
| `VORWATCH_FIM_DIRS` | `/etc /usr/local/bin /usr/local/sbin` | Folders watched for content, owner and mode |
| `VORWATCH_BLOCKLIST_URL` | FireHOL level1 | Threat list |
| `VORWATCH_TRUSTED_CIDRS`, `VORWATCH_TRUSTED_CIDRS_URL` | unset | Addresses that never raise a new-connection alert |
| `VORWATCH_NGINX_LOG` | `/var/log/nginx/access.log` | Web log |
| `VORWATCH_NGINX_REQ_THRESHOLD`, `VORWATCH_NGINX_404_THRESHOLD` | `200`, `20` | Alert thresholds |
| `VORWATCH_DNS_LOG` | unset | Resolver log for new-domain tracking |
| `VORWATCH_DROPPER_PATHS` | `/tmp /dev/shm /var/tmp` | Folders watched for new executable files. git's own `<hook>.sample` files in a repository's `hooks` folder are passed over only when byte for byte the same as the samples this machine's git ships |
| `VORWATCH_GIT_TEMPLATES` | git's own template `hooks` folder | Where those samples are read; one outside the watched folders |

## Turn checks off (all on by default, set `false`)

`VORWATCH_VULN_SCAN`, `VORWATCH_KEV_SCAN`, `VORWATCH_LIB_SCAN`, `VORWATCH_SW_SCAN`, `VORWATCH_NODEWATCH`, `VORWATCH_APP_SCAN`, `VORWATCH_EXTRA_SCAN`, `VORWATCH_ROOTKIT_SCAN`, `VORWATCH_ROOTKIT_SIGNS`, `VORWATCH_CIS_CHECKS`, `VORWATCH_HARDENING_CHECKS`, `VORWATCH_PROC_WATCH`, `VORWATCH_HEALTH_CHECKS`, `VORWATCH_INVENTORY_CHECKS`, `VORWATCH_HIDDEN_CHECKS`, `VORWATCH_FIM_CHECKS`, `VORWATCH_RULE_CHECKS`, `VORWATCH_PKGVERIFY`, `VORWATCH_DOCKER_AUDIT`, `VORWATCH_PERMS`, `VORWATCH_EXPOSURE`, `VORWATCH_DROPPER_SCAN`, `VORWATCH_CRED_SCAN`, `VORWATCH_HISTORY_TAMPER_SCAN`, `VORWATCH_SSRF_SCAN`, `VORWATCH_UA_ROTATION_SCAN`, `VORWATCH_BUILD_TOOL_SCAN`

## Application checks

| Setting | Default | Meaning |
|---|---|---|
| `VORWATCH_APP_DIRS` | `/srv /opt /var/www /home /root` | Where your apps are |
| `VORWATCH_WEB_ROOTS` | read from nginx/apache | Web folders, or `none` |
| `VORWATCH_ADMIN_URLS` | unset | Loopback URLs that must refuse an anonymous GET, or `none` |
| `VORWATCH_APP_ALLOW` | `/etc/vorwatch/app-allow.conf` | One rule per line: check, path or URL, text |
| `VORWATCH_APP_PROOF` | `true` | Ask your own web server whether flagged files are served |
| `VORWATCH_APP_LOGS` | `true` | Search access logs for earlier requests |
| `VORWATCH_APP_EXTERNAL` | `true` | Run installed scanners: gitleaks, trivy, hadolint, checkov, semgrep, opengrep |
| `VORWATCH_ENGINES_DIR` | `<VORWATCH_DIR>/engines` | Where `vorwatch engines install` puts scanners |
| `VORWATCH_ENGINE_TIMEOUT` | `45` | Seconds for the Dockerfile and Terraform scanners |
| `VORWATCH_SEMGREP_CONFIG` | unset | Your local rules; semgrep and opengrep do not run without them |
| `VORWATCH_FLOW_MAX_FILES` | `3000` | Files of a large project indexed to follow calls between files |
| `VORWATCH_APP_TIMEOUT` | `300` | Seconds |
| `VORWATCH_TAINT` | `true` | Follow request input across files |
| `VORWATCH_LIB_ROOTS` | `/home /opt /srv /var/www` | Folders searched for lockfiles . When `node_modules` or a `.venv` next to a lock file holds another version, `vorwatch libs` says `NOTE: ... lock file says X 1.0 but 1.2 is installed`; results are from the lock |
| `VORWATCH_LIB_MIN_SEVERITY` | `HIGH` | Lowest library severity that alerts |
| `VORWATCH_PROBE_URLS` | unset | Your sites on this machine, for `posture`: one GET each plus TLS handshakes; headers, cookies, certificate and page content are checked |
| `VORWATCH_PROBE_OWN_HOSTS` | unset | Host names you own, e.g. `example.com`, that `VORWATCH_PROBE_URLS` may also name. Exact match, https with a verified certificate, one GET each, no redirects followed; no old TLS test and no active checks. Names that lead to private addresses are refused |
| `VORWATCH_PROBE_SITES` | unset | Sites `probe` may check |

## Opt-in checks

| Setting | What it turns on |
|---|---|
| `VORWATCH_BACKUP_CHECKS=true` | Age, access and coverage of the backups listed in `/etc/vorwatch/backups.json` ([COMMANDS.md](COMMANDS.md)) |
| `VORWATCH_BACKUP_HOURS`, `VORWATCH_BACKUP_TIMEOUT` | How often `check` looks (default 6 hours); seconds for one answer of your backup tool (120) |
| `VORWATCH_BACKUP_CONFIG` | Another place for that file |
| `VORWATCH_PROBE_ACTIVE=true` | GET-only open redirect, CORS, echo and debug-page checks on your `VORWATCH_PROBE_URLS` sites (loopback only) |
| `VORWATCH_TOKEN_ENV_FILE`, `VORWATCH_TOKEN_NAMES`, `VORWATCH_TOKEN_MAX_AGE_DAYS` | Watch the age and validity of named tokens in a file (names default `CF_API_TOKEN`, 90 days) |
| `VORWATCH_JOB_CHECKS=true` | Watch the scheduled jobs listed in `/etc/vorwatch/jobs.json` ([COMMANDS.md](COMMANDS.md)) |
| `VORWATCH_JOBS_CONFIG` | Another place for that file |
| `VORWATCH_VERIFY_LIST` | JSON list for `verify watch`, checked with the daily posture run |
| `VORWATCH_CERT_HOSTS` | Extra hosts whose certificates are watched |

## Registry and cloud account sign-in

Used only when the matching service is switched on. Use read-only credentials.

| Setting | Use |
|---|---|
| `VORWATCH_REGISTRY_HOST` | The only registry your sign-in is sent to |
| `VORWATCH_REGISTRY_TOKEN`, or `VORWATCH_REGISTRY_USER` and `VORWATCH_REGISTRY_PASSWORD` | Registry sign-in for `image --pull` |
| `VORWATCH_PULL_MAX_MB` | Largest image pulled (default 2048) |
| `VORWATCH_AWS_ACCESS_KEY_ID`, `VORWATCH_AWS_SECRET_ACCESS_KEY`, `VORWATCH_AWS_SESSION_TOKEN`, `VORWATCH_AWS_REGIONS` | `cloud api aws` (region default `us-east-1`) |
| `VORWATCH_AZURE_TOKEN`, `VORWATCH_AZURE_SUBSCRIPTION` | `cloud api azure` |
| `VORWATCH_GCP_TOKEN`, `VORWATCH_GCP_PROJECT` | `cloud api gcp` |

## Alerts and keys

| Setting | Meaning |
|---|---|
| `VORWATCH_EMAIL_TO`, `VORWATCH_EMAIL_FROM`, `VORWATCH_RESEND_API_KEY` | Email through Resend |
| `VORWATCH_EMAIL_FREQUENCY` | `monday` (default: Sunday 22:00 server time, Monday morning in Australia) or `daily` (22:00) |
| `VORWATCH_EMAIL_CRON` | cron line for the summary email, in place of the above |
| `VORWATCH_EMAIL_URGENT_COOLDOWN_HOURS` | hours between urgent emails of one type (default 4) |
| `VORWATCH_URGENT_ALSO` | comma separated pieces of alert text that are also sent at once |
| `VORWATCH_HIT_LOGS` | match code findings with your web access logs: `auto` or a list of files. Unset: off ([HITS.md](HITS.md)) |
| `VORWATCH_HIT_DAYS` | how many days of requests to count (default 7) |
| `VORWATCH_BLOCK` | `true` allows `vorwatch block apply` and `enforce`. Unset: rules are only printed ([BLOCK.md](BLOCK.md)) |
| `VORWATCH_BLOCK_ALLOW` | addresses and ranges a block rule always lets through |
| `VORWATCH_BLOCK_WATCH_HOURS` | hours a rule must be log-only before it may block (default 24) |
| `VORWATCH_APACHECTL`, `VORWATCH_CADDY`, `VORWATCH_CADDYFILE` | paths of apachectl and caddy, and of the Caddyfile (default `/etc/caddy/Caddyfile`) | |
| `VORWATCH_BLOCK_DIR`, `VORWATCH_NGINX` | folder for the rule files (default `/etc/nginx/vorwatch`, `/etc/apache2/vorwatch` or `/etc/httpd/vorwatch`, `/etc/caddy/vorwatch`), and the path of the nginx program |
| `VORWATCH_NEW_WATCH` | set to `false` to turn off the watch for new things |
| `VORWATCH_CROWDSEC_API_KEY`, `VORWATCH_CROWDSEC_BLOCKLIST_ID` | use a CrowdSec blocklist too |
| `VORWATCH_WEBHOOK_URL`, `VORWATCH_WEBHOOK_LEVEL` | https webhook; `urgent` (default) or `all` |
| `VORWATCH_SLACK_WEBHOOK_URL` | Slack (switch `slack`) |
| `VORWATCH_TELEGRAM_BOT_TOKEN`, `VORWATCH_TELEGRAM_CHAT_ID` | Telegram (switch `telegram`) |
| `VORWATCH_ALERT_WEBHOOK_URL`, `VORWATCH_ALERT_WEBHOOK_TOKEN` | JSON webhook (switch `alert-webhook`) |
| `VORWATCH_NOTIFY_LEVEL` | `urgent` (default) or `all` |
| `VORWATCH_SYSLOG_ADDR` | Syslog target (switch `syslog` if remote) |
| `VORWATCH_ABUSEIPDB_KEY` | Address reputation in reports |
| `VORWATCH_CF_API_TOKEN`, `VORWATCH_CF_ZONE_ID` | Cloudflare, read only |
| `VORWATCH_HETZNER_TOKEN`, `VORWATCH_DO_TOKEN` | Read-only cloud firewall tokens |
| `VORWATCH_DOMAINS`, `VORWATCH_CT_KNOWN` | Your registered domains and known host names, for certificate records (switch `ct`) and domain checks (`domain-dns`, `domain-rdap`, `domain-whois`, `domain-web`) |
| `VORWATCH_SITE_PROOF` | A secret word; your sites at a hosting service show it in `/vorwatch-<word>.txt`, so that a site that is not yours is reported (switch `domain-web`) |
| `VORWATCH_DOMAIN_WARN_DAYS` | Days before a registration ends to warn (default 30) |
| `VORWATCH_DNS_SERVER` | DNS server for the domain and mail checks, `ADDRESS` or `ADDRESS:PORT` (default: the system's) |
| `VORWATCH_MAIL_DOMAINS`, `VORWATCH_DKIM_SELECTORS` | Mail record checks |
| `VORWATCH_AI_URL`, `VORWATCH_AI_MODEL`, `VORWATCH_AI_KEY` | Your model for `cloud explain` and `ai-scan` |
| `VORWATCH_AI_TIMEOUT` | Seconds `opinion` and `cloud explain` wait for your model (default 600) |
| `VORWATCH_AI_EFFORT` | Thinking level sent by `ai-scan` (default `low`; `none` sends nothing) |
| `VORWATCH_AI_PRICE_IN`, `VORWATCH_AI_PRICE_OUT` | Your model's USD price per million tokens, for the `ai-scan` estimate and limit. Both are needed to send to another machine |
| `VORWATCH_AI_STRINGS` | `keep` lets `ai-scan` send strings to another machine; recognised secrets are still removed |
| `VORWATCH_FIXPR_REPO`, `VORWATCH_FIXPR_TOKEN` | Repository and token for `vorwatch fix-pr` (switch `fix-pr`). This token can write: use a fine-grained one (GitLab: a project access token) for that repository only |
| `VORWATCH_FIXPR_HOST` | `gitlab`, `bitbucket`, `gitea` or `forgejo` for `vorwatch fix-pr`; the default is GitHub |
| `VORWATCH_GITEA_URL` | The https address of your Gitea or Forgejo server for `vorwatch fix-pr`; no default |
| `VORWATCH_OFFLINE` | `true` blocks all outside calls |

To silence a known item until a date, add `YYYY-MM-DD text` to `allow.txt` in the data folder. For a file change, the text must be the full path, a folder ending in `/`, or text starting `FILE-WATCH`.

Service switches are in `/etc/vorwatch/cloud.conf`; see [CLOUD-AND-PRIVACY.md](CLOUD-AND-PRIVACY.md).

## Precision tiers and folders

| Setting | Default | What it does |
| --- | --- | --- |
| `VORWATCH_SHOW_EXTRA_TIER` | false | Also show lower-precision results. One command: `--extra-tier` on app, report, triage, evidence, sarif or ci. They are always counted. Left off, they do not fail the CI gate; turned on, they count at their own severity. |
| `VORWATCH_PAR_ROOTS` | see below | Folders for SBOM and posture helpers. Unset: the LIB_ROOTS, APP_DIRS and WEB_ROOTS folders if LIB_ROOTS or APP_DIRS is set, else /home /opt /srv /var/www. |

## Chat and paging channels

All off until turned on with `vorwatch cloud on discord|teams|ntfy|pagerduty|gotify|mattermost|matrix|zulip|healthchecks|uptime-kuma`. Alert text is redacted first.

Gotify, Mattermost, Matrix, Zulip, Healthchecks and Uptime Kuma: tested against local stand-in servers only, not against the real services.

| Setting | Use |
|---|---|
| `VORWATCH_DISCORD_WEBHOOK_URL`, `VORWATCH_TEAMS_WEBHOOK_URL`, `VORWATCH_NTFY_URL`, `VORWATCH_NTFY_TOKEN`, `VORWATCH_PAGERDUTY_ROUTING_KEY` | your own address or key |
| `VORWATCH_NOTIFY_LEVEL` | `urgent` (default) or `all` |
| `VORWATCH_GOTIFY_URL`, `VORWATCH_GOTIFY_TOKEN` | your server and an application token |
| `VORWATCH_MATTERMOST_WEBHOOK_URL` | an incoming webhook |
| `VORWATCH_MATRIX_URL`, `VORWATCH_MATRIX_TOKEN`, `VORWATCH_MATRIX_ROOM` | your homeserver, an access token, and the room ID (starts with `!`; put it in single quotes). Messages are not end-to-end encrypted, so use a room without encryption |
| `VORWATCH_ZULIP_URL`, `VORWATCH_ZULIP_EMAIL`, `VORWATCH_ZULIP_API_KEY`, `VORWATCH_ZULIP_CHANNEL`, `VORWATCH_ZULIP_TOPIC` | your server, a bot's address and key, the channel, and the topic (default `Vorwatch`) |
| `VORWATCH_HEALTHCHECKS_URL` | the check's ping address |
| `VORWATCH_UPTIME_KUMA_URL` | the push monitor's address, without the part from the `?` |
| `VORWATCH_NOTIFY_NAME` | what to call this server |

The Healthchecks and Uptime Kuma pings are sent when `vorwatch check` ends and hold no alert text. If the data folder could not be written, a failure is sent instead. No ping comes when the check does not run, and your monitor raises that alarm. Set its expected interval to match your cron schedule.

Monitoring: `vorwatch-check --dir DATA` (Nagios, Zabbix) and `vorwatch-exporter --dir DATA` (Prometheus textfile).

## Setuid programs

Every check looks for new setuid programs. Folders under `/home` can hold millions of files, so they are walked once a
day (`VORWATCH_SUID_FULL_HOURS`, default 24). A new setuid file there is reported within that time; `vorwatch check --now`
looks at once.
