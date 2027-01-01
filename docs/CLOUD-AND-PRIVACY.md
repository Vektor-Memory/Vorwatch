# Cloud and privacy

Vorwatch has no telemetry and no Vorwatch server. Nothing is sent to its authors. Some checks call other services. This page lists them.

## Controls

```bash
vorwatch cloud list               # what is on, what is sent, to whom
sudo vorwatch cloud off NAME      # turn one off
sudo vorwatch cloud offline on    # block all of them
vorwatch cloud ledger             # what was called
```

Switches are stored in `/etc/vorwatch/cloud.conf`. `VORWATCH_OFFLINE=true` in `vorwatch.conf` also blocks them. If the switch file exists but cannot be read, calls are blocked. Recorded calls go to `outbound.jsonl` in the data folder.

## On by default

Several of these do nothing until you give a key or address.

| Name | To | What is sent |
|---|---|---|
| `os-cve` | api.osv.dev | OS package names and versions |
| `library-cve` | api.osv.dev | Library names and versions, also of known open source libraries copied into a project |
| `kev` | www.cisa.gov | Nothing, a list is downloaded |
| `eol` | endoflife.date | Names of installed products and Docker images looked up |
| `node-releases` | nodejs.org | Nothing, a list is downloaded |
| `blocklist` | raw.githubusercontent.com or your address | Nothing, a list is downloaded |
| `crowdsec` | admin.api.crowdsec.net | Your key and list id, only if set |
| `trusted-ranges` | your address | Nothing, a list is downloaded, only if set |
| `cloudflare-edge` | api.cloudflare.com | Your token and zone id, only if set |
| `token-verify` | api.cloudflare.com | The watched token, only if set |
| `ip-reputation` | api.abuseipdb.com | Visitor IP addresses from your web log, only with a key |
| `email` | api.resend.com | Alert or report text and recipients, only if set |
| `webhook` | your webhook | Alert text and server name, as for `slack`, only if set |
| `ui-forward` | your webhook, Slack or Telegram | Finding titles and file paths, only if set up |

## Off until you turn them on

| Name | To | What is sent |
|---|---|---|
| `cpan-advisories` | raw.githubusercontent.com | Nothing: the CPAN Security Advisory list (Artistic-2.0) is downloaded |
| `fix-commits` | github.com, patch-diff.githubusercontent.com; api.osv.dev | The address of the public fix commit or pull request an advisory names (in its references, its text, or as the fixed point of a GIT range), when `vorwatch reach` runs and the advisory lists no function; a pull request's patch comes from patch-diff.githubusercontent.com. When the advisory names none, up to 3 of its CVE, PYSEC or GHSA ids are looked up at api.osv.dev for one, even with `library-cve` off. The patch is kept in the data folder |
| `nvd-pods` | services.nvd.nist.gov | Names of the public repositories of pods in `Podfile.lock` (or at an exact version in a `Podfile` without one), without versions. Needs `cocoapods-specs` too. At most 20 new names a run; answers are kept a week |
| `cocoapods-specs` | cdn.jsdelivr.net, cdn.cocoapods.org | Names of public pods in `Podfile.lock` or a `Podfile`, with versions when a podspec is read; their public repository names and tags then go to api.osv.dev, as do those of the few pods matched by name (React Native's copies of C++ libraries among them) |
| `maven-central` | repo.maven.apache.org or `VORWATCH_MAVEN_URL` | Names and versions of Maven parent and BOM files that are not on this machine |
| `registry-pull` | the registry you name, and hosts it signs you in or serves files from | Image name, and your registry sign-in if you set one |
| `signature-verify` | the image registry and Sigstore, through your cosign | Image name or signature data |
| `discord`, `teams`, `ntfy` | your own webhook or server | Redacted alert text and the name you chose |
| `gotify`, `mattermost`, `matrix`, `zulip` | your own server or webhook | Redacted alert text and the name you chose, with your token |
| `healthchecks`, `uptime-kuma` | hc-ping.com or your own server | That a check finished, or could not save its results; no alert text |
| `pagerduty` | events.pagerduty.com | Redacted urgent alert text and the name you chose |
| `signed-webhook`, `google-chat` | your own address | Redacted alert text and the name you chose |
| `jira`, `github-issues` | your Jira site; api.github.com | Redacted alert text as tickets, and your token |
| `defectdojo` | your own DefectDojo server | Redacted findings and file paths as SARIF, and your token, only with `vorwatch send defectdojo` |
| `finding-issues` | api.github.com | Redacted findings and file paths as issues, and your token, only with `vorwatch send issues` |
| `fix-pr` | api.github.com, gitlab.com, api.bitbucket.org or your `VORWATCH_GITEA_URL`; registry.npmjs.org, proxy.golang.org, sum.golang.org, rubygems.org, pypi.org, index.crates.io, repo.packagist.org | Your token, and a new branch and pull or merge request with raised library versions, only with `vorwatch fix-pr`; names and versions of the packages to raise, to the registry of their kind. Other locked packages are queried too: for `uv.lock`, `Cargo.lock` and `pnpm-lock.yaml` those that use the raised one, for `Pipfile.lock` every other locked package |
| `splunk` | your own Splunk HTTP Event Collector | Redacted findings and file paths as events, and your token, only with `vorwatch send splunk` |
| `elasticsearch` | your own Elasticsearch server | Redacted findings and file paths as documents, and your API key, only with `vorwatch send elastic` |
| `datadog` | your Datadog site | One event with redacted findings and file paths, and your API key, only with `vorwatch send datadog` |
| `backup-read` | your backup repository, or tarsnap.com, through your own restic, borg, kopia or tarsnap | That tool's own sign-in. The list of backups is only read; `backup test-restore` also fetches the files it compares |
| `key-check` | the provider that issued each key | A key found in your files, to its own provider only (see below) |
| `engine-modules` | the module sources named in your Terraform files | Requests for the remote modules, made by your own Trivy |
| `rpm-advisories` | dl.fedoraproject.org or cdn.amazonlinux.com | Nothing about your packages, an advisory list is downloaded when you scan such an image |
| `pr-comment` | your code host (GitHub or GitLab) | Your token and a summary with problem titles and file paths, only with `ci --comment` or `ci --annotate` |
| `hetzner-fw` | api.hetzner.cloud | Your token, read only |
| `do-fw` | api.digitalocean.com | Your token, read only |
| `hetzner-account`, `do-account` | api.hetzner.cloud, api.digitalocean.com | Your token; servers, droplets and databases are read (`vorwatch-cloudapi`; DigitalOcean answered on an account with nothing to judge, Hetzner refused the token tried) |
| `aws-api`, `azure-api`, `gcp-api` | amazonaws.com, management.azure.com, googleapis.com | Your read-only key or token; resources are listed and read, no vendor CLI (`vorwatch-cloudapi`; AWS and Azure have connected live, with most rules untested on real resources; the Google Cloud API connects) |
| `syslog` | a collector on another machine | Alert and finding text, server name |
| `slack` | hooks.slack.com | Alert text with secrets taken out; addresses, paths and e-mail addresses are kept so that an attacker's address can be blocked (sign-in alerts name the network only), server name |
| `telegram` | api.telegram.org | Alert text with secrets taken out; addresses, paths and e-mail addresses are kept so that an attacker's address can be blocked (sign-in alerts name the network only), server name |
| `alert-webhook` | your second webhook | Alerts as JSON, as for `slack`, server name |
| `aws-posture`, `azure-posture`, `gcp-posture` | your cloud provider, through its CLI | Your CLI sign-in; resources are listed and read |
| `epss` | api.first.org | CVE ids found on this server |
| `k8s-live` | your cluster, through `kubectl` | Read requests with your sign-in |
| `cf-posture` | api.cloudflare.com | Your token and zone id; reads only: zone settings, DNSSEC, firewall, rate limit and managed rules, bot protection, DNS records (up to 2,000) and the token's own permissions, so a token that can also write is named. Anything it cannot read is reported as not checked. One zone per run |
| `ct` | crt.sh, api.certspotter.com | Your domain names |
| `licences` | api.deps.dev | Names and versions of packages with no known licence (`sbom --online`) |
| `dns-mail` | your DNS resolver | Your mail domain names, and the names in their SPF and MX records |
| `domain-dns` | your DNS resolver | Your domain and host names, and the names their records point to. With `VORWATCH_HOSTING_OWNER` set, also TXT questions for `_github-pages-challenge-<account>.<your domain>` and `asuid.<your host name>` |
| `domain-rdap` | data.iana.org, then the registry of each domain (for .com: rdap.verisign.com) | Nothing to IANA, a list is downloaded; your domain name to its registry |
| `domain-whois` | whois.iana.org, then the WHOIS server of a registry without RDAP, in plain text | The top-level name to IANA; your domain name to that registry. Its server's address is looked up with the system resolver, which the ledger does not list. Needs `domain-rdap` too |
| `domain-web` | Your own host names that lead to a hosting service | One plain HTTP request for `/` (GitHub Pages, S3, Heroku, Fastly, Vercel, Shopify, Surge, Google Cloud Storage, Pantheon, Azure App Service, Alibaba Cloud OSS). With `VORWATCH_SITE_PROOF`, also a request for your proof file, over HTTPS when redirected there. Needs `domain-dns` too |
| `ai` | a model on this machine | One finding, redacted |
| `ai-remote` | a model on another machine | One finding, redacted (needs `ai` on too) |
| `ai-code` | a model on this machine | Your source code, comments and recognised secrets removed, only with `ai-scan --send` |
| `ai-code-remote` | a model on another machine, over https | The same (needs `ai-code` on too) |

Redaction is pattern based. Run `vorwatch cloud explain FINDINGS --dry-run` to see the text first.

## Code sent by `ai-scan`

Comments, recognised secrets, email addresses and IP addresses are removed by pattern. Heredocs, strings over more than one line, statements that give a secret-like name a written value, and lines that still look secret are withheld. For a model on another machine every string of 4 characters or more is also replaced (`VORWATCH_AI_STRINGS=keep` turns that off). Patterns can miss things, and the rest of your code is sent as it is. Look first with `vorwatch ai-scan FOLDER --show FILE`. A model on another machine is subject to that provider's terms. A local server can itself forward to a remote one; Vorwatch cannot see that. The estimated cost uses your prices (`VORWATCH_AI_PRICE_IN`, `VORWATCH_AI_PRICE_OUT`, USD per million tokens) or, for a preview only, assumed ones. Sending to a model on another machine needs both prices. Set a limit with your provider too.

## Your own domains (off by default)

List the registered domains you own in `VORWATCH_DOMAINS`, then `sudo vorwatch cloud on domain-dns` and `domain-rdap`. They run daily, and with `vorwatch cloud domain`.

- **Who is asked:** your DNS resolver, which asks the name servers of the names in question; IANA for the list of registries; the registry of each domain. With `domain-whois` and `domain-web` off, no WHOIS and no request to the hosts themselves. Each question is in `vorwatch cloud ledger`.
- **Names looked at:** the domain, `www`, the names in `VORWATCH_CT_KNOWN`, and names under your domain that the last daily `ct` check found.
- **An alias (CNAME) to a missing name** is a risk, not a proven takeover: Vorwatch never tries to claim it. GitHub Pages, S3 and some other services answer for every name, so DNS cannot tell; those aliases are listed for you to look at. An alias hidden behind a proxy such as Cloudflare, and an address you gave back to a cloud provider, are not seen.
- **Is the site yours?** Optional. Set `VORWATCH_SITE_PROOF` to a secret word (16 to 64 letters, digits, `-`) and publish `/vorwatch-<word>.txt`, holding that word, on each site you keep at a hosting service. With `domain-web` on, an alias whose site answers without it is reported (MEDIUM). This covers the services listed in the check that answer for every name (GitHub Pages, S3, Netlify, Vercel, Heroku and others) and Azure-style names. Someone who has read the word could copy the file; over a service without HTTPS it travels in plain text.
- **Is the site yours, without a proof file?** Optional. `VORWATCH_HOSTING_OWNER="github:ACCOUNT azure:VERIFICATION-ID heroku:DNS-TARGET"` names your accounts. With `domain-dns` on, a site is taken as yours only when the alias and a record that the service itself documents as blocking other accounts both name yours: an alias to `ACCOUNT.github.io` with a `_github-pages-challenge-ACCOUNT` TXT record on your domain (a domain verified for that account); an alias to `*.azurewebsites.net` with `asuid.<name>` holding your verification ID; an alias that is exactly the DNS target Heroku gave your app. These are TXT questions to your DNS resolver, recorded in the ledger; nothing is sent to the services. Anything else stays unknown: a TLS certificate is not used, since whoever sets the name up at the service gets one from the same issuer. Netlify, Vercel and Firebase records are not used: whether they stop another account was not established.
- **Nothing is set up there:** with `domain-web`, the not-found answers of GitHub Pages and S3 (tried on stand-ins) and of Heroku, Fastly, Vercel, Shopify, Surge, Google Cloud Storage, Pantheon, Azure App Service and Alibaba Cloud OSS (written from their documentation, not checked against the live services) are reported HIGH. Each needs both the status and the words; anything else stays unknown.
- **Registration:** warns 30 days before the end (`VORWATCH_DOMAIN_WARN_DAYS`), HIGH in the last 7. Only HIGH findings raise an alert; the others are in the report. Some registries, mostly of countries, offer no RDAP or no end date; that is said, not passed over.
- Missing CAA, DNSSEC or transfer lock is advice, in the extra tier.
- **Not checked: whether your domain is on a blocklist.** Read on 2026-12-28: Spamhaus allows free use for non-commercial purposes only, abuse.ch may ask commercial users for a paid subscription, and SURBL limits free use by size of organisation. Vorwatch cannot know whether you qualify, so it does not ask them.

## Not listed by `vorwatch cloud`

- Requests to your own servers: `probe`, `posture` for the sites in `VORWATCH_PROBE_OWN_HOSTS` (one GET each), `fleet` over SSH, certificate checks and admin address checks. Offline mode still stops `fleet`, `posture` requests to those sites, and probes of other machines.
- `vorwatch engines install` downloads release files from GitHub and PyPI (pip then fetches Checkov's dependencies from your package index) only when you run it. Offline mode blocks it; each download is recorded.
- `install.sh --with-dashboard` downloads one dashboard file from this project's GitHub releases. Only with that option; offline mode blocks it. It prints the address and is not written to the call record.
- Scanners you installed yourself (`gitleaks`, `trivy`, `hadolint`, `checkov`, `semgrep`, `opengrep`) are started with downloads and usage reports switched off where they have such a switch. They are separate programs, so Vorwatch cannot block their network use. Trivy is kept from Terraform with remote modules unless you turn on `engine-modules` (listed above); each such run is recorded. Turn them all off with `VORWATCH_APP_EXTERNAL=false`.
- Cloud CLIs may contact their vendor to sign in.

## What stays on the server

The data folder holds baselines, alerts and findings, including file paths and addresses. It also holds copies of `/etc/passwd` and `/etc/shadow` taken by `baseline` for change detection (mode 600). Treat the folder as sensitive.

## Signed webhook and tickets (off by default)

Set up in `vorwatch.conf`, then `vorwatch cloud on signed-webhook|google-chat|jira|github-issues`.

- **Signed webhook:** check `X-Vorwatch-Signature` (`sha256=` HMAC of `X-Vorwatch-Timestamp`, a dot, and the body) and refuse old timestamps.
- **Tickets:** urgent alerts (all with `VORWATCH_NOTIFY_LEVEL=all`), one per alert, at most 5 new ones a run. Filed ones are kept in `tickets.json` and searched for by label first. A closed ticket is not reopened or raised again.
- **GitHub Issues:** a public repository is refused. GitHub was run live on a test repository, Jira Cloud live with made-up scan data; Jira Data Center was not tried.

## Findings to DefectDojo or GitHub Issues (off by default)

`vorwatch send` reads a SARIF file made by Vorwatch. Look first with `--dry-run`: it makes no call and needs no token. **Both were tested against local stand-in servers only, never a real DefectDojo or GitHub.**

- Only rule, severity, text, file path and line are sent. Secrets are masked by pattern, and patterns can miss some. In issues, a finding about a secret has its text left out entirely.
- File paths are sent. A path inside a project is not shortened; a full path is.
- Tokens come from the settings only, are never printed, and redirects are not followed. The address must be https, except on this machine.
- **Issues:** a public repository is refused unless `--allow-public OWNER/NAME` names it. Earlier issues, open or closed, are found by the label `vorwatch-finding` and a hidden mark in the text, so nothing is filed twice; a file that is renamed counts as new. Issues are not closed. Ignored and extra-tier findings are never filed.
- `github-issues` is a separate switch, for alerts and library tickets.

## Fix pull requests (off by default)

```bash
sudo vorwatch cloud on fix-pr                          # VORWATCH_FIXPR_TOKEN in vorwatch.conf
vorwatch fix-pr /srv/app                               # diff for the local files; needs no switch
vorwatch fix-pr /srv/app --repo me/app                 # diff against the default branch, and a plan id
vorwatch fix-pr /srv/app --repo me/app --open PLAN-ID  # open the pull request
vorwatch fix-pr /srv/app --host gitlab --repo group/app  # the same on gitlab.com: a merge request
vorwatch fix-pr /srv/app --host bitbucket --repo workspace/app   # Bitbucket Cloud
vorwatch fix-pr /srv/app --host forgejo --repo me/app            # or gitea; server in VORWATCH_GITEA_URL
```

**Run for real on throwaway private repositories only:** one pull request on GitHub on 2026-12-28, and on 2026-12-30 pull requests on GitHub and merge requests on gitlab.com that changed requirements, `package-lock.json`, `pom.xml`, .NET project, Gradle catalog, `pyproject.toml`, `Gemfile.lock`, `yarn.lock`, `pnpm-lock.yaml`, `go.mod`/`go.sum` and classic-layout `poetry.lock` files ([record](../parity/records/live-runs.json)). Public repositories, branch protection and a fine-grained token were not tried. On 2026-12-29 the changed `yarn.lock`, `pnpm-lock.yaml`, `go.mod`/`go.sum`, `Gemfile.lock` and `poetry.lock` of small made-up projects with a few public packages were accepted by yarn 1.22, pnpm 9.15, Go 1.24, Bundler 2.5 and 4.1 and Poetry 2.5 (frozen or verifying install); no pull request was opened in that check.

- Nothing runs on its own: no scheduled check, dashboard or MCP call starts it. `--open` needs the plan id of a diff you were shown. If the repository or the plan changed since, the id does not fit and nothing is sent.
- It makes one commit on a new `vorwatch/fix-ID` branch and one pull request. It has no code to merge, delete, force or move an existing branch. Use a fine-grained token for that one repository (Contents and Pull requests, write), and protect your default branch as well. On GitLab use a project access token (the `api` scope is needed); only gitlab.com, not your own GitLab server.
- No git command, package manager, install script or project code runs on the server. **Your CI does run with the new versions when the branch arrives**, with whatever secrets it gives to branches of the same repository.
- Files are taken from the repository, not from the server, so local changes and local secrets are not sent. Secrets in the lines around a change are masked in the diff on your screen, by pattern.
- Changed: requirements files with exact versions, `package-lock.json` version 2 and 3 with `package.json`, and versions written out in `pom.xml`, .NET project files, `Directory.Packages.props` and Gradle version catalogs, and exact pins in `pyproject.toml` (the last two only where no lockfile exists). Also the lock files in the next point. Everything else (newer yarn, PDM, hashed requirements) is listed with the command to run yourself.
- `yarn.lock` (yarn 1), `pnpm-lock.yaml` (version 9 and 6; 6 with stand-ins only), `go.mod` with `go.sum`, `Gemfile.lock`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `Cargo.lock` and `composer.lock` are changed only when the new version needs exactly what the old one needed (for Go: the same `go.mod` requirements and Go version) and every range that can be read accepts it. Your manifest (`package.json`, `Gemfile`, `pyproject.toml`, `Pipfile`, `Cargo.toml`, `composer.json`) is not changed for these. Checksums are the ones registry.npmjs.org, sum.golang.org, rubygems.org, pypi.org, index.crates.io or repo.packagist.org give; none is computed from a package or made up, and the signature of the Go checksum database's log is not checked. For Go, a package your code uses from the new version may need a `go.sum` line that is not there: your CI has to show that. Old `go.sum` lines stay.
- An npm package is raised only if every package that uses it accepts the new version, everything the new version needs is already in the lockfile, and it brings no new install script. The checksum comes from registry.npmjs.org. Packages the new version no longer needs stay in the lockfile until your next `npm install`. For `uv.lock`, `Pipfile.lock` and private sources: a package is asked about at pypi.org only where the lockfile shows it comes from there; where a `Pipfile.lock` leaves that open, nothing is asked and nothing changed. A `pnpm-lock.yaml` does not say where a package came from: where an `.npmrc` names a registry other than registry.npmjs.org, nothing is asked and nothing changed, and a package taken from a file, a folder or git is not asked about. For requirements files, `pyproject.toml`, Maven and .NET such conflicts are not checked: your CI has to show them.
- Each changed file is read again: the old version must be gone and nothing else may differ. That does not show that your code still works.
- Versions that may break your code are left out unless you add `--major`.
- A public repository is refused unless `--allow-public OWNER/NAME` names it: the pull request says what is vulnerable there until it is merged.
- While an earlier Vorwatch pull request is open, no second one is made.
- Code fixes drafted by a model are not built: only library versions are raised, and your own code is never changed. `vorwatch cloud explain` describes one.

## Findings to Splunk, Elasticsearch, Datadog or a SonarQube file

**Tested against local stand-in servers only, never a real Splunk, Elasticsearch, Datadog or SonarQube.** Formats follow the vendor documentation read on 2026-12-27.

- Sent: rule, severity, text, file path and line. The text of a finding about a secret is replaced. Masking is by pattern and can miss some. Ignored and extra-tier findings are left out.
- **Splunk:** every send adds the events again. A server with a self-signed certificate is refused.
- **Elasticsearch:** a finding already in the same index is not added twice. A data stream or rollover may hold it again.
- **Datadog:** one summary event a run, HIGH only unless `--min` says less.
- **SonarQube:** nothing is sent; the file is for your scanner. It uses the `impacts` form, which older SonarQube versions do not read. Paths must be relative to the project folder.

## Live key check (off by default)

`vorwatch cloud on key-check`, then `vorwatch keycheck` (`--dry-run` sends nothing). It sends each found GitHub, Slack, Hugging Face, DigitalOcean, npm, SendGrid, GitLab, Stripe, OpenAI, Anthropic, OpenRouter, Groq, Replicate, Linear, Notion, Figma, Postman, Brevo or Pulumi key to that provider's read-only identity or scopes request, and records the call without the key. The provider may log the request. Do not turn it on where keys belong to self-hosted copies of these services.

Tried live with Groq only, on 2026-12-27: a working throwaway key was reported as working, and a made-up key as rejected. The deleted key was not checked again. The other providers are tested with a mocked network. Record: `parity/records/key-check-2026-12-27.json`.
