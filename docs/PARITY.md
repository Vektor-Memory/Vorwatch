# Feature parity

The best grade each row can get. A run of `parity/scoreboard.py` can lower a grade, never raise it.
green: shipped and tested. basic: works, but narrower. partial: not fully run for real. missing: not built.

| Row | Feature | Grade | Still needed |
|--|--|--|--|
| G1 | Library advisories (OSV) | green |  |
| G2 | Lockfile readers | green |  |
| G3 | SBOM, CycloneDX and SPDX | green |  |
| G4 | VEX import, CycloneDX | green |  |
| G5 | Licence report and gate | green |  |
| G6 | Malware packages | green |  |
| G7 | Package install behaviour | green |  |
| G8 | Secrets in files, packed and encoded | green |  |
| G9 | Public files and admin addresses | green |  |
| G10 | Code scan, request to sink | basic | better recall on unseen code |
| G11 | Cross-file flow | green | nothing; types are read from declarations, constructor calls and return types across the project, not worked out as a compiler does: list and map contents, conflicting or generated types stay unknown, and object types in Rust, Swift and Scala are not resolved |
| G12 | More languages | basic | Kotlin, Rust, Swift and Scala are followed through functions and files, without type inference. Rust paths, redirects and pages are in the extra tier: they were noisy on projects not seen before. First-run recall on small sample apps was 23 of 36 by our own count (Rust, Swift and Scala) and 14 of 18 with no safe twin flagged (Kotlin, follower only; written by someone who had read it, and its four misses have been added since); the other added languages keep pattern rules |
| G13 | Custom rules | green |  |
| G14 | Docker, compose, nginx, systemd | green |  |
| G15 | Kubernetes and Terraform | green |  |
| G16 | CloudFormation, ARM, Bicep, Helm | green | nothing; compared with the real Helm and Bicep on made-up samples. Registry modules and remote templates are counted, parameter files are not read |
| G17 | CI and git posture | green |  |
| G18 | Checksum and signature checks | green |  |
| G19 | Attack paths | basic | Run as root on 2026-12-30 (parity/records) on a local WSL2 sandbox with systemd, nginx and Docker, made-up apps only, not an internet server. A container is matched by its mounted or compose folder, root inside a container counts only when that container is privileged or holds the Docker socket or the whole file system and the flawed file is mounted into it (those three cases tried on a stand-in docker only), and a secret file only its owner can read gives no path |
| G20 | Personal data exposure | green | nothing; names, addresses and health words inside running text are not read, only in named columns, keys and dumps; the number types added in 0.17.0 are proven on made-up data only |
| G21 | Passive web checks | basic | Own public sites are opt-in, one GET each. Run for real on 2026-12-30 (parity/records) on two public sites the owner approved: one redirect and one page, with header findings on both; the page content was read and nothing was found in it, so content findings are proven on local servers only |
| G22 | Merge gate, new findings only | green |  |
| G23 | SARIF and GitLab reports | green |  |
| G24 | Triage and ignore | green |  |
| G25 | Many servers | basic | a new live run: the code it speaks for changed after the last one. Collected over real SSH on 2027-01-01 (parity/records) by a home machine from a temporary container on an internet server, with a key locked to the export command; a fixed finding cleared on the next pull. One remote server, not a full install. With a locked key use `fleet pull`: the live `fleet` page only says that the key allows just the export. A fixed finding stays until the next daily scan or `check --now` |
| G26 | MCP server, read only | green |  |
| G27 | Findings probed in web logs | green | Run by hand on 2026-12-30 on a live internet server: its real nginx logs were read (59,064 requests, no probe of the made-up app), and a probe written into a separate test log was found. Off by default, read only. Rewritten or proxied paths may not match, request bodies are not seen, and a probe is not a breach |
| 1 | Secrets in git history | green |  |
| 2 | Secrets in image layers | green |  |
| 3 | Reachability | basic | the affected functions: most advisories list none (Ruby, Java and all GHSA records never do), and reading them from the fix commit is off by default and often finds none (a commit named only by the advisory's CVE or PYSEC record, or only as the fixed point of a GIT range, is read too, and can show a path but not rule one out; only github.com commits and pull requests are read (a pull request's patch from patch-diff.githubusercontent.com)). Measured 2027-01-01 (benchmarks/fixcommits.py, seed 1, 80 advisories each that list no function): a fix commit gave functions for 46 on PyPI and 33 on npm; whether they are the right functions is not measured |
| 4 | Go programs | green |  |
| 5 | Published parity table | green |  |
| 6 | Image package scan | green |  |
| 7 | Registry pull | green |  |
| 8 | Docker runtime audit | green |  |
| 9 | Server checks | green |  |
| 10 | Alert delivery | basic | Alert, scheduled-report, ping, syslog and ticket-creation sends now keep a delivery log line (deliveries.jsonl, beside the call ledger): the receiver's message id, or "accepted" or "sent" when it gives none. One real test email and one real Slack message sent on 2026-12-30 (parity/records) and both arrived, as the owner confirmed. Sent with the helpers: the sends of vorwatch check itself (urgent email and webhook) and the other chat services have run only against local stand-ins, not for real |
| 11 | End of life | green |  |
| 12 | Dashboard and roles | green |  |
| 13 | DNS mail records | green |  |
| 14 | Subdomains from certificate records | green |  |
| 15 | Pre-commit hook | green |  |
| 16 | Model explain, scan, review | green | nothing; one live run is saved: gpt-oss-120b passed 5 of 5 steps on made-up samples. A slower-thinking model (GLM 5.3 Flash) passed 4 of 5: it used up the reply limit |
| 17 | VS Code extension | green | nothing; public in the Visual Studio Marketplace since 2026-12-27. Run in VS Code on Windows only |
| 18 | Cloudflare posture | basic | Run for real on 2026-12-30 (parity/records) with read requests only (whether the token could also write was not checked) |
| 19 | Pull request comments | green |  |
| 20 | CI templates | green |  |
| 21 | Image and file signatures | green |  |
| 22 | Live key check | green | nothing; live with Groq only on 2026-12-27: a real throwaway key passed and a made-up one was rejected (parity/records). The other providers are tested with a mocked network |
| 23 | Ticket creation | basic | Run live on 2026-12-30 (parity/records) on GitHub Issues, and on Jira Cloud with made-up scan data (Jira Data Center not tried) |
| 24 | Ticket closing | basic | Run live on 2026-12-30 (parity/records) on GitHub Issues, and on Jira Cloud with made-up scan data (Jira Data Center not tried) |
| 25 | Sign-in through a proxy | green |  |
| 26 | Dashboard install | green | nothing; `install.sh --with-dashboard` gets a preview for Linux x86_64 or aarch64, a GitHub pre-release since 2026-12-27, pinned by SHA-256 and not signed. The x86_64 file is downloaded, installed and opened in every scoreboard run; the aarch64 program was run when it was built, not downloaded again since. Not in the npm package |
| 27 | Runtime detections (Tracee) | green |  |
| 28 | renv, Podfile, cpanfile | basic | an open advisory source that lists pods by name; public pods are matched by repository and version (164 of 171 compared in four public apps, 2026-12-27) and, with `nvd-pods` on, by product name in NVD (seven libraries under their NVD names). libwebp before 1.3.2 (CVE-2023-4863) and AFNetworking 2.5.1 (CVE-2015-3996, NVD only) are reported; NVD matching by name misses products named otherwise and has not been measured on real apps. renv is read from renv.lock only; with no lock file, only exact versions in cpanfile and Podfile are matched, the rest is listed as not checked. On 46 public Podfile.lock files (2027-01-01), 197 of 483 public pods were compared and none matched; 8 false alarms from one Firestore fuzzing record against other Firebase pods were found and fixed; NVD name matching added no hit, so its accuracy is still not measured |
| 29 | Your own data-flow records | green |  |
| 30 | OpenVEX import | green |  |
| 31 | AWS, Azure, Google Cloud | partial | Azure and Google Cloud have not been read for real. Tried on 2026-12-30 (parity/records): AWS answered every read in one region; no Azure sign-in was present; the Google Cloud project at hand refused all four reads (service switched off or no read role) |
| 32 | Hetzner and DigitalOcean | partial | a Hetzner token that is accepted, and DigitalOcean resources to judge. Tried on 2026-12-30 (parity/records): DigitalOcean answered every read but the account showed no droplet, database or firewall; Hetzner refused the token (HTTP 401) |
| 33 | Independent accuracy | partial | better recall on unseen test sets |
| 34 | Active web attack testing | missing | not built by choice |
| 35 | Runtime blocking | basic | nginx, Apache 2.4 and Caddy 2 for applying rules, never tried on a production server. On 2027-01-01 log-only, block and undo of one SQL injection route rule passed with made-up requests on real nginx 1.24, Apache 2.4.58 and Caddy 2.6.2 in a temporary container on a server (24 hour wait set to 0, end date not checked). Earlier: on 2026-12-30 a temporary WSL2 server's nginx 1.24 blocked and released a made-up attack (with the 24 hour wait set to 0). On 2026-12-31 the tests passed against a private nginx 1.24 on WSL2 with made-up requests: log-only, block and undo for a route rule and a User-Agent rule; Cookie and own-header rules blocked before their end date and not after it. Off by default: you put in one rule for one route, first log-only, then blocking, with an end date and undo. A rule looks at one place, the address line (default) or one header; nginx cannot check a request body, so attacks there or elsewhere pass, and a determined attacker can word a request around the patterns. fail2ban, Cloudflare and ModSecurity rules are printed only (Cloudflare and ModSecurity never tried on a server by Vorwatch itself; on 2026-12-31 the printed Apache 2.4 and Caddy 2 rules, edited to block, answered three made-up attacks with 403 and let normal requests through in temporary Docker containers, and as printed only logged them); fail2ban 1.0.2 read and matched them on that temporary server, Cloudflare has not read its rules. No blocking inside the application; on 2027-01-01 (UTC 2026-12-31) a blocking rule on nginx and Apache was still enforced on its last day and no longer on the next, with a faked server clock in a temporary container (Caddy rules have no end date) |
| 36 | Automated penetration agents | missing | not built by choice |
| 37 | Automatic fix pull requests | basic | more file kinds and code hosts. Off by default, and opened only by your command after the diff was shown: version bumps in requirements files, package-lock.json, pom.xml, .NET project files, Gradle version catalogs, exact pins in pyproject.toml where no lockfile exists, Gradle build scripts, setup.cfg, packages.config, and yarn 1, pnpm 9, Go, Bundler, Poetry, Cargo, uv, Composer and Pipfile lock files where the new version needs exactly what the old one needed; other lockfiles and your own code are not changed. Bitbucket Cloud, and Cargo, uv, Composer and Pipfile locks: stand-ins only. GitHub or gitlab.com: run for real once, on GitHub, on 2026-12-28 (parity/records) on a throwaway private repository, one pull request for one npm and one Python package; on 2026-12-30 one request each on a throwaway private GitHub repository and a gitlab.com project changed a Gradle catalog, pom.xml, a .NET project file, requirements, pyproject.toml, Gemfile.lock and yarn.lock together; later the same day one more request on each changed package-lock.json, pnpm, Go and Poetry files; public repositories, branch protection, a fine-grained token and a PEP 621 poetry.lock have not been tried; on 2026-12-29 changed yarn, pnpm, Go, Bundler and Poetry files of made-up projects were accepted by the real tools (no pull request); on 2026-12-30/31 one more merge request was opened in a private gitlab.com test project and a second open refused, on a commit before the later private-package-name fix (ticket runs on GitHub and Jira passed earlier on 2026-12-30, rows 23-24; a later attempt, 2026-12-30/31, did not pass); on 2027-01-01 a pull request was opened on a private repository on a throwaway Gitea 1.23.8 and Forgejo 11.0.16 (made-up project, no public server); a second open was refused |
| 38 | Backup health | basic | a run with a real Tarsnap account: none exists, so Tarsnap was tried with stand-in programs only. kopia 0.23.1 was run for real (parity/records). Off by default, reads only. borg 1.2.8 was run for real on 2026-12-30 (parity/records) on local repositories of made-up files; it also read one over SSH from a throwaway server on the same machine. restic is run for real on a local repository; other tools by a folder or marker file, age, size and access only; on 2027-01-01 borg 1.2.8 over SSH and kopia 0.23.1 over SFTP were read from a second container, on a commit the record does not name (the kopia SFTP fix was made during that run); a repository on another machine was not tried |
| 39 | Account and SSH key audit | green | nothing; run on made-up servers. Settings are read from the files, not from the running SSH server; accounts from a directory service are not read |
| 40 | Unusual sign-ins and log changes | green | nothing; run on made-up logs. SSH sign-ins only; an account that already signs in from many networks is no longer named for a known key |
| 41 | Domain registration and dangling DNS | basic | whether an answering site at a hosting service is yours is told only when you put your proof file on your sites (VORWATCH_SITE_PROOF) or name your hosting account in VORWATCH_HOSTING_OWNER (both tested on stand-ins only); without either, only the nothing-is-set-up answer of eleven named services is found (GitHub Pages and S3 tried on stand-ins; the others written from their documentation, not checked live); WHOIS end dates are read only in clear forms. Run live on one healthy domain (without WHOIS and HTTP); the problems were found on stand-in servers only |
| 42 | Scheduled jobs that stopped | green | nothing; off by default, only the jobs you name. Most cron logs do not say how a job ended, so a marker file is needed for that. Tried on Ubuntu; Fedora and Alpine by made-up logs |
| 43 | Databases and panels open to the internet | basic | a run on a server with a public address, and firewalld rules tried on a real server (nftables and firewalld rules are now worked out port by port; nftables was compared with real output in containers, firewalld with real connections in containers; jumps to your own chains, named sets, verdict maps and rich rules are now followed; sets whose entries expire or are added by rules, and what is not understood, are listed as not checked). Reads this server only; a firewall in front of it is not seen |
