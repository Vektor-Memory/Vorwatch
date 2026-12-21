# Changelog

All notable changes to Vörwatch are documented here.

## [0.15.1] - 2026-12-21

### Added
- **Library vulnerability watch** (`LIB-VULN-WATCH`, `vorwatch libs`): checks npm (`package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, global packages), Python (`requirements.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, installed packages), Go (`go.mod`), Rust (`Cargo.lock`), PHP (`composer.lock`), Ruby (`Gemfile.lock`), Java (`gradle.lockfile`) and .NET (`packages.lock.json`) against OSV.dev. Each finding shows its severity and the version that fixes it. Alerts cover HIGH and above, once per package and advisory.
- **Installed software and Docker watch** (`SOFTWARE-EOL-WATCH`, `SOFTWARE-VERSION-WATCH`, `IMAGE-AGE-WATCH`, `vorwatch software`): finds about 80 well-known tools you have installed, reads their versions, and checks them against endoflife.date. Flags release lines that are out of support or close to it, newer patches for tools your package manager does not own, and Docker base images that are unsupported or old.
- **Node.js runtime check** (`NODE-VERSION-WATCH`): compares your Node with the newest release in the same line, and flags apps still running an older Node than the one on disk.
- **Self-test.** Each scanner first looks up a known-vulnerable test package. If that lookup fails or a scan crashes, vorwatch raises `LIB-SCAN-ERROR` or `SOFTWARE-SCAN-ERROR` instead of reporting a clean result.
- Report sections and Alert Summary counters for all of the above. New settings: `VORWATCH_LIB_SCAN`, `VORWATCH_LIB_HOURS`, `VORWATCH_LIB_MIN_SEVERITY`, `VORWATCH_LIB_ROOTS`, `VORWATCH_LIB_MAX_ALERTS`, `VORWATCH_SW_SCAN`, `VORWATCH_SW_HOURS`, `VORWATCH_IMAGE_MAX_DAYS`, `VORWATCH_EOL_SOON_DAYS`, `VORWATCH_EOL_EXTRA`, `VORWATCH_NODEWATCH`.
- `install.sh` copies the two new helper programs, `vorwatch-libscan` and `vorwatch-eolscan`.

### Changed
- Path-scanning, adaptive-scan and high-request-volume alerts fire once per kind and IP per day. The IP still goes to the ban-candidate log on every cycle.
- The package section of the report says how many installed packages have known issues but no upgrade yet, instead of "none found".

### Fixed
- `install.sh` no longer stops with "USER: unbound variable" when run as root without `$USER` set.

## [0.13.0] - 2026-12-14

### Added
- **Package files changed** (`PKG-INTEGRITY-WATCH`): once a day, `dpkg --verify` reports system files that a package installed and that have since changed or gone missing. Config files are skipped. Debian and Ubuntu only.
- **Risky containers** (`DOCKER-WATCH`): running containers that are privileged, use the host network or process list, mount the Docker socket or a sensitive host folder, publish a port on every interface, or run an image older than 120 days.
- **Signs of a rootkit** (`ROOTKIT-SIGNS`): a non-empty `/etc/ld.so.preload`, programs started with `LD_PRELOAD`, out-of-tree or unsigned kernel modules, kernel modules with well-known rootkit names, folders named like `...`, and something listening on a classic backdoor port.
- **Writable or ownerless files** (`PERMS-WATCH`): once a day, files and folders anyone can write to, and files with no owner. Temp, container and database folders are skipped.
- **Exposed services** (`EXPOSURE-WATCH`): services that listen on every interface and that ufw allows in from anywhere. A service the firewall holds back is not reported.
- A switch for each (`VORWATCH_PKGVERIFY`, `VORWATCH_DOCKER_AUDIT`, `VORWATCH_ROOTKIT_SIGNS`, `VORWATCH_PERMS`, `VORWATCH_EXPOSURE`) and ATT&CK tags for the new alerts.

All five report new findings only. The first run records what is there, so an existing issue is not repeated every 15 minutes.

## [0.12.0] - 2026-12-08

### Added
- Log rules for SSH, sudo and nginx, with explain and simulate, including simple SQL and script injection rules.
- Web page report (`vorwatch html`) and a several-server view over SSH (`vorwatch fleet`).
- File integrity with owner and mode, hidden process and port checks, inventory of accounts, packages and services.
- Host checks: SSH, kernel, firewall, updates, accounts, mounts, permissions, clock, logging, services and resources.
- Allowlist with an expiry date, webhook alerts, extra urgent alert kinds, ATT&CK tags and address labels.
- Probe: weak ciphers, folder listings, robots.txt, status, debug and framework pages.

All new checks report only. The first run records what is there; later changes alert.

### Fixed
- The outbound address watch skips every reserved private and shared range.
- `vorwatch probe` reports a bad certificate instead of "could not reach".

## [0.11.1] - 2026-12-04

### Fixed
- `vorwatch check` no longer stops part way when no Cloudflare token is set,
  so the checks after it run.
- `vorwatch probe` runs after an npm install and reads its settings from the
  config file.
- `vorwatch-install` after an npm install now finds its files.
- The installer stops with a message if it cannot copy a program.
- The setup wizard works when run directly as root.
- README: correct npm package name and clone address.

## [0.11.0] - 2026-12-04

### Added
- **`vorwatch probe <your-site>`**: setup checks from the outside with curl and
  openssl: security headers and content policy, old TLS, cookie flags, cross-origin
  rules, open redirects, TRACE, and (on loopback only) exposed files. Reports what
  is new or fixed since the last run. It is not a penetration test.
- **Persistence watch**: new or changed cron jobs, systemd units and SSH keys.
- **Setuid watch**: new setuid programs.
- **Disk watch**: warns when a disk is 90% full.

## [0.10.5]

### Added
- Certificate expiry watch, including the certificate nginx is actually serving
  and failed renewal services.
- Token watch: age of server tokens and Cloudflare token expiry. Off until
  `VORWATCH_TOKEN_ENV_FILE` is set.

### Fixed
- Tailscale listening ports no longer reported as new.
- SSH alerts skip your trusted address ranges.
- Log lines with no client address are ignored.

## [0.10.3] - 2026-09-14

### Added
- **`VORWATCH_REPORT_EXCLUDE_IPS`** — comma-separated IPs excluded from the
  nginx top-5 source IP list in `vorwatch report`, so a known-safe IP
  (e.g. your own) doesn't crowd out real signal in the report.

### Fixed
- README example output used a sample IP sharing the real site owner's
  `/24` subnet, differing only in the last octet — replaced with a fully
  unrelated fictional address.

## [0.10.2] - 2026-09-13

### Fixed
- **File integrity check false positive on authorized_keys** -
  `CRITICAL_FILES` resolved `$HOME/.ssh/authorized_keys` using the
  shell's `$HOME`, which differs depending on invocation context
  (`/home/ubuntu` under cron, `/root` under `sudo vorwatch check`).
  Running the check manually with `sudo` after a baseline captured
  without it (or vice versa) compared two genuinely different file
  paths and alerted a false "critical file changed". Now resolves the
  real user's home directory once via
  `getent passwd "${SUDO_USER:-$(id -un)}"`, stable regardless of how
  the check is invoked.
- `VORWATCH_CROWDSEC_BLOCKLIST_ID` now accepts multiple comma-separated
  blocklist IDs, downloaded and merged independently — a 403 on one
  unsubscribed/mistyped ID no longer aborts the refresh for IDs that do
  work.

## [0.10.1] - 2026-09-12

### Added
- **Cloudflare edge-blocked probe detector** - queries the Cloudflare
  GraphQL Analytics API (`httpRequestsAdaptiveGroups`, free on all
  plans) for requests Cloudflare blocked at the edge (4xx) that never
  reached origin nginx logs, and matches them against the same
  `HIGH_VALUE_404_TARGETS` signature list used by the weighted
  secret-filename scoring check. Closes a real blind spot: an attacker
  sweep can be fully edge-blocked and completely invisible to every
  log-based check in this project. Configured via
  `VORWATCH_CF_API_TOKEN` / `VORWATCH_CF_ZONE_ID` (both unset by
  default - the check is a no-op with no network calls until both are
  set). Degrades gracefully on API/auth failure, same pattern as the
  CrowdSec integration.

## [0.10.0] - 2026-09-12

### Added
- **Credential & AI API key exposure scan** — sweeps `.git-credentials`,
  `.gitconfig`, shell history, SSH config, and cloud CLI cred files
  (AWS/Azure/GCP) for embedded Anthropic/OpenAI/GitHub key patterns and
  `user:token@` git URLs.
- **SSRF / cloud-metadata payload detector** — flags nginx requests
  targeting `169.254.169.254`, GCP/Azure metadata endpoints, and
  `file://`/`dict://`/`gopher://` wrapper abuse as a dedicated CRITICAL
  category, separate from generic 404 noise.
- **UA-rotation / crawler-impersonation detector** — flags a single IP
  presenting 2+ distinct known-crawler identities (reuses
  `KNOWN_BOT_UA_REGEX`), with per-IP trusted-CIDR suppression.
- **Weighted high-value secret-filename scoring** — `.env`,
  `terraform.tfstate`, `service-account.json`, `id_rsa`, etc. bypass
  count-threshold logic and alert on first hit.
- **Docker/containerd port-churn filter** — ephemeral-range,
  127.0.0.1-only ports owned by `docker-proxy`/`containerd`/`kubelet`
  no longer trigger new-listening-port alerts.
- **Process-linked outbound connection tracking** — first-seen outbound
  IP alerts now include the owning process/binary, not just the IP.
- **Polymorphic dropper detection** — flags new executable files dropped
  in `/tmp`, `/dev/shm`, `/var/tmp` within the last 24h.
- **Adaptive scan velocity detector** — flags a single IP hitting 15+
  distinct 400/403/404 paths in one log window (autonomous/AI-driven
  scanning signature, distinct from single-path brute force).
- **Build-tool / exploit-foundry detector** — flags non-root execution
  of compilers/build tools (`gcc`, `make`, `npm`, `cargo`, etc.) on the
  bare host, with a configurable path exception
  (`VORWATCH_BUILD_TOOL_EXCLUDE_PATHS`) for legitimate app-level builds.
- **Shell history tampering detection** — flags `.bash_history`/
  `.zsh_history` symlinked to `/dev/null` or truncated to 0 bytes.
- **fail2ban bridge** — SSRF, high-value-secret, and adaptive-scan hits
  now write to `/var/log/vorwatch-actionable.log`, picked up by a
  dedicated `vorwatch-actionable` jail for automatic banning.
- **CrowdSec blocklist integration** (optional, off by default) — merges
  a CrowdSec Service API blocklist into the same IP-reputation check as
  the existing firehol list via `VORWATCH_CROWDSEC_API_KEY` /
  `VORWATCH_CROWDSEC_BLOCKLIST_ID`.

### Fixed
- UA-rotation detector no longer false-positives on real crawlers whose
  UA string drifts slightly between requests (Googlebot, Applebot) —
  dedupes on matched bot name, not raw UA string.

### Notes
- All new checks degrade gracefully with zero new required dependencies
  — still pure coreutils/awk/grep, consistent with the project's
  dependency-free design goal.
- Design informed by Anthropic's September 2026 Threat Intelligence
  Report (GTG-50014, GTG-50020, GTG-50021, GTG-20006, GTG-10007) and
  live findings on this project's own production VPS.

## [0.9.1] and earlier
- See git history — no changelog was kept prior to 0.10.0.
