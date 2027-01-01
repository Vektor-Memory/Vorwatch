# Changelog

All notable changes to Vörwatch are documented here.

## [0.17.0] - 2027-01-01

- Fewer false alarms: a secret that only a script reads which nothing starts or loads no longer makes the running application look unprotected (extra tier). One secret found by two checks in the same file counts as one thing to fix.
- Fewer false alarms: an unset key of an outside service (`OPENAI_API_KEY`, `SENDGRID_API_KEY` and the like) is LOW, on one line for each application: the feature does not work, but no check is switched off.
- Libraries: a copy that a globally installed npm package carries inside itself now names that package (`update npm, which carries this copy of tar`), and all of its copies count as one thing to fix. Before, the command shown (`npm install -g tar@...`) did not replace the copy.
- "Not checked" puts files and folders held back for the same reason on one line, with every path named. Sockets, units turned off with a link to `/dev/null` and `lost+found` are no longer listed there, because they hold nothing of yours to check.
- Faster secret search with the same results: words are looked for before patterns, and a file that is the same in several archives is searched once. On Linux it uses more than one processor (`VORWATCH_APP_JOBS=1` turns that off). npm's download cache (`_cacache`) is no longer searched for secrets.
- Fewer false alarms: a request whose host is fixed in its options (`https.request({hostname: HOST, path})`) is not an address a visitor chooses.
- Fewer false alarms: results of the extra tier no longer make a running program look weak.
- Fewer false alarms: a password in a list of made-up keys (a scanner's own test set) is in the extra tier, unless the list holds one real-looking key.
- The PM2 dump and the rclone settings are LOW while only their owner can read them. A `curl -k` that only reads the status code is in the extra tier.
- More secrets written across lines, in lists or inside calls are masked in reports (the whole statement after a secret-named value is read).
- Fixed, dashboard: a findings file over 4 MB was read from its end only, so its first findings were left out without a "not checked" line.
- Fixed, libraries: some `setup.py`, Gradle, `pom.xml` and .NET declarations were passed over without a "not checked" line.
- Fixed: one advisory record with a null or misshapen entry ended the whole library or system-package scan.
- Fixed, system packages: advisories of Amazon Linux 2 extras (such as `ALAS2KERNEL-5.10-…`) were not listed.
- Fixed, `ci`: "folder(s) could not be read" and copied libraries that were not compared did not count as not checked.
- Fixed, `ci`: a run that ended INCOMPLETE could still print grade A.
- Fixed, libraries: a `Cargo.toml`, `composer.json`, `Gemfile` and other manifests with no lock file that is read were passed over without a "not checked" line, so `ci` could pass with grade A.
- Fixed, dashboard: after `ui-team.json` was deleted, a browser that had signed in as a team member could still set findings aside until its session ended.
- Fixed: more checks that failed or never ran showed as clean: counts with no baseline, blocklist, DNS log or rootkit tool; a failed Cloudflare edge query, system-advisory scan, Docker query or timed-out file search; gaps missing from the fleet page and export.
- Fixed: an error page or cut download could replace the trusted ranges, the CrowdSec list or the KEV list with part of one.
- Fixed: crafted Go, PHP and Swift files could stall a scan for many seconds.
- Fixed: an OSS-Fuzz record for a repository's own library was dropped when the fuzz project has another name.
- Fixed, masking: a `compare_digest` call with `.encode("utf-8")` printed the value.
- Fixed: `status` showed the configured cron schedule, not the installed one.
- `vorwatch ci` now ends a passing run with PASSED and the number of files, and warns about an empty folder. `ci`, `fix-pr` and `cloud` say what was wrong with their arguments.
- Fixed, masking: a `[` or `]` inside one item of a one-line password list left every item of the list in clear.
- Fixed, `vorwatch cloud domain`: an unused Pantheon name was missed, and so was one behind a Vercel custom-domain target (`vercel-dns`). More WHOIS end-date forms are read.
- Fixed, masking: comparisons, fallback values, one-line password lists and bold labels printed a secret; two kinds of input could stall every output for seconds.
- Fixed, `vorwatch block`: the Caddy rule tested the address after rewrites, so on many sites it matched nothing while saying it was blocking.
- Fixed, alerts: a client-chosen log field could reach the suggested `ufw` command, and Markdown links rendered on Discord.
- Fixed, tickets: a ticket a person reopened or closed another way is no longer filed again.
- Fixed, `reach` and `ci`: a TypeScript fix is also matched with the built files; code after a Rust test module no longer counts as test code.
- Fixed, `vorwatch backup`: a kopia repository over SFTP was always refused as one that can start another program. Only one set to use an outside `ssh` is refused now.
- Fixed: a finding that returns after `ticket-close` closed its ticket now gets a new ticket. A ticket a person closed is not filed again.
- Tickets: `ticket-close` reads every page of open tickets (up to 1000), keeps a ticket open while the package has the same advisory at another version, skips Jira transitions such as "Won't Do", sets a required resolution, and carries on past a ticket the tracker refuses.
- `cloud cloudflare` also reads TLS 1.3, HSTS, HTTPS rewrites, browser check, security level, development mode, DNSSEC, Universal SSL, rate limit and managed rules, a skip-everything rule, bot protection, and every page of DNS records (wildcard, private address, no CAA). What cannot be read is reported as not checked.
- New: `vorwatch block apply --for apache|caddy` adds log-only, blocking, end date and undo for Apache 2.4 and Caddy 2, off by default. Log-only, block and undo passed on Apache 2.4.58 and Caddy 2.6.2 in temporary containers, not on a production server.
- Fixed, alerts: "High request volume" and "Path-scanning pattern" were written to the log but never reached the urgent email, webhook or chat channels.
- Fixed, alerts: a long webhook message is no longer cut inside a character, and a long ntfy message stays a message instead of becoming an attachment.
- `vorwatch reach` reads more from a fix commit: a fix written in TypeScript (or another file that is built into JavaScript) is matched with the built files, and method signatures with modifiers or a return type are recognised. A fix that also changes a source file in a language that is not read no longer counts as ruling a call path out. A match through a built file never does either.
- Pods: React Native's copies of boost, glog, fmt, folly and double-conversion, and `libdav1d`, `sqlite3` and `OpenSSL-Universal` 3.x, are matched to their upstream repository by a name map. A range in a `Podfile` or `cpanfile` with no lock file is reported only for advisories that cover every released version it allows; the pod or module stays listed as not checked.
- A project too large to index in full is now reported as an error, not a note, and `vorwatch ci --online-libs` reports advisory details it could not fetch as not checked.
- A daily check now also reports as an error a cross-file pass that stops at a size, step or file limit, a file cut at 1 MB, a Go program that could not be read and server addresses over the posture limit.
- A cross-file pass that runs out of time is now reported as an error, not only in the status line, so missed findings are not silent and earlier ones are not marked fixed.
- Fixed: the dashboard answered a campaign of several hundred rows with a blank 413; the printed Apache rule's blocking line stopped logging blocked requests; the printed nginx rule now says it blocks at once.
- Fixed: `ai-scan` and `k8s files` reported a missing folder as clean; `doctor`, `fix-plan`, `reach`, `history`, `fix` and `vex` ignored unknown options; `sbom` and `html` failed late or with a raw error on an output that cannot be written.
- Fixed, code checks: false alarms after a check ending in `abort()` or `sys.exit()`, some guarded or fixed values in JavaScript, `File(x).getName()`, Swift `\(bind:)`, Rust `file_name()` and HTML encoding, and a C copy into room sized for it.
- Fixed, code checks: false alarms on JavaScript query marks built for a list, Java enum values in ORDER BY, a PHP host check, a C `strlen` test before `strcpy`, and `execlp` of a fixed program with no shell.
- Fixed: app and software findings from other servers' reports did not show in the dashboard.
- Fixed: the dashboard left out other servers' posture findings and showed an old report as current after a failed pull.
- Dashboard: known exploited, EPSS and fixed version on Findings with a filter; sorting; filters kept in the address; grouping by package or file; recommended next actions; severity counts that open the matching findings; a licence page and SBOM download from the files `vorwatch sbom` saved.
- New: code checks for passwords hashed with a fast hash, predictable secrets, cookie flags turned off, CORS open to every site with cookies, and mass assignment. The less certain forms are in the extra tier.
- Fixed, from an outside review: verdicts that outlived a changed parameter list or annotation; PHP script and onclick escaping that was taken as safe; firewall rules wrongly read as blocked; `fix-pr` sending private package names to public registries; a crash on a decision id that is not text; slow `filter` with many findings; and false alarms for C argv wrappers and `preg_quote` on fixed values.
- `domain-web` now also reports an alias to an Alibaba Cloud OSS bucket that answers that the bucket does not exist. Written from its documentation, tried on a stand-in only.
- Fixed: a false alarm or ignore was lost when lines were added or removed elsewhere in the file. New verdicts follow the flagged statement and its function; verdicts saved earlier work as before. The dashboard sets those aside only while the file is byte for byte the one judged; after any edit it lists them as open (`vorwatch triage` still sets them aside; record the verdict again to set it aside on the dashboard).
- `vorwatch exposed` now follows jumps and gotos to your own nftables chains, named sets and verdict maps, and works out firewalld rich rules, where these were listed as not checked. Sets whose entries expire or are added by rules, and what is not understood, still are.
- Fixed: a `cpanfile` or `Podfile` with no lock file was skipped without a word. Its modules or pods are now listed as not checked.
- Fleet reports (`fleet export`, `pull`, `view`) now carry posture findings and attack paths. The live `fleet` page no longer says a server did not answer when its SSH key allows only the export.
- Attack paths: root inside a container now counts when that container is privileged, or holds the Docker socket or the whole file system, and the flawed file is mounted into it.
- The urgent email, the plain digest email and the webhook that `vorwatch check` sends itself now write a line to `deliveries.jsonl` (time, channel, host, and the message id the receiver gave back, or `accepted`), as the helper channels do. It needs python3.
- Swift: a method call is now followed to the right class across files, read from declarations, constructor calls, written return types, fields, protocols and extensions.
- `vorwatch report` now names system packages with known issues that have no upgrade in apt's lists, such as a glibc waiting for `apt-get update` or Ubuntu Pro; before, they were left out without a word.
- Fixed: `vorwatch exposed` could say blocked when an iptables rule with a match taking no value or two let the port in. Passwords in `curl -U`/`--proxy-user`, `mosquitto_passwd -b` and account SQL are now masked. `fix-pr` no longer drops a table after `files = []` in poetry.lock or leaves quoted pnpm versions behind. An odd NVD record no longer ends the library scan. Rust: `regex::escape` and shell quoting no longer count as HTML escaping.
- The extra tier keeps at most 8 JavaScript results of a kind per file. It now says how many more it left out.
- New in Java and Kotlin: more risky calls are followed (Groovy, OGNL, SpEL, Ktor client and HTML response bodies). Rust: fewer extra-tier false alarms when input was escaped or checked.
- Changed, secrets: in test, example and document files, a secret that local scoring is very sure of, an `Authorization` header value, a signed web token and a Docker registry sign-in are now listed without `--extra-tier`, ranked LOW (they do not fail `--fail-on HIGH`), unless the line shows the value is made up. Expect more LOW findings in test folders. New: HTTP Basic sign-ins (`Basic` followed by base64 of user:password) and passwords written into `CREATE`/`ALTER USER` or `IDENTIFIED BY` SQL.
- Fixed: with ufw active, `vorwatch exposed` called a port blocked when a rule that `ufw status` does not show let it in (an ACCEPT added with `iptables` or in ufw's `before.rules`). The whole `iptables -S` list is now read too. Where it cannot be read or judged, or nothing in it closes the port and the INPUT policy is ACCEPT (as for IPv6 that ufw does not manage), the port is "not checked".
- Fixed: passwords shown in alerts, reports and fix-pr diffs: `curl -uUSER:PASSWORD` (also `-su`, `-sSu`), `mosquitto_pub`/`mosquitto_sub -P PASSWORD`, and SonarQube `squ_`, `sqp_` and `sqa_` tokens. Vorwatch's own words "also unset" are no longer redacted.
- Fixed: the JavaScript/TypeScript check could run for minutes on a crafted file of wide regular expressions, or on a file where many functions declare the same name (jQuery plugins), and then drop that file.
- `vorwatch fix-pr` also changes yarn 1, pnpm 9, Go, Bundler and Poetry lock files where the new version needs exactly what the old one needed, and can open a merge request on gitlab.com (`--host gitlab`). The changed yarn 1, pnpm 9, Go, Bundler and Poetry files were accepted by those tools on small made-up projects; a pull request on GitHub and a merge request on gitlab.com with each were run for real on throwaway private repositories.
- Fixed: a long run of `token:` with no spaces could take seconds to mask (20 s for 100 KB).
- Fixed: secrets were still shown in some comparison calls, password lists over several lines and multi-line `ENV.fetch` blocks.
- Fixed: a Caddy rule could miss its route when `uri strip_prefix` or `rewrite` is set; it now checks the address as sent and as rewritten.
- Fixed: backup check: kopia config keys are read in any letter case, as kopia reads them. A config that turns on outside `ssh` or names an `apiServer` that way, or gives a key twice, is refused.
- Fixed: an OSS-Fuzz record for one project in a shared repository (Firestore in firebase-ios-sdk) was reported against other pods from it, such as FirebaseAuth.
- CocoaPods: with the new `nvd-pods` service (off by default), public pods are also compared with NVD by product name, so AFNetworking 2.5.1 (CVE-2015-3996) is reported. It sends repository names to services.nvd.nist.gov, asks at most 20 new names a run and keeps answers a week. This product uses the NVD API but is not endorsed or certified by the NVD.
- `vorwatch reach`: when an advisory names no function and no fix commit, a commit named by its CVE or PYSEC record in OSV.dev is read (only with `fix-commits` on). It can show a call path, never rule one out. The fixed commit at the end of a GIT range in the advisory or in those records is read the same way. With `fix-commits` on, the CVE, PYSEC or GHSA ids go to api.osv.dev, and pull request patches come from patch-diff.githubusercontent.com.
- New code rules, MEDIUM or LOW (none fails `--fail-on HIGH`): fast hashes used for passwords (`weakpass`), predictable random secrets, cookies without secure or HttpOnly, CORS that lets any site call with the user's cookies, and mass assignment of every field the client sends.
- Benchmark scorer: Python `deserialization` and Java `nullderef` findings are now matched to the answer files. They were reported before but scored 0. No detection changed.

- New in JavaScript/TypeScript: regular expressions that can take exponential or polynomial time are reported in the extra tier (`redos`). The check is not complete: it says nothing about an expression it cannot judge within its limit.
- More JavaScript/TypeScript in the extra tier: jQuery plugin options read as HTML, text read back from the page and put in as markup, and further kinds of merge that can write into `Object.prototype`. Input is now followed into generator functions, functions stored as `x["name"]` and handlers whose arguments are written `Request, Response`.
- New in JavaScript/TypeScript: a `replace` that changes only the first `<`, quote or `../` is reported (`escaping`); weaker forms are in the extra tier.
- More JavaScript/TypeScript file path sinks (`fs.exists`, `fs.lstat`, `send`, `require` of request input) and names read from zip and tar entries.
- New: `vorwatch check` says which services still run a library that was replaced by an update and need a restart (`PROCESS-WATCH`). It reads only and restarts nothing. It needs root; otherwise it says it did not check. Tried on made-up process trees only.
- New: `vorwatch export junit` and `vorwatch export asff` (AWS Security Hub format). Both only print; nothing is sent. The ASFF output has not been checked against AWS.
- `vorwatch exposed` now works out nftables and firewalld rules port by port where it can, and says "not checked" where it cannot (jumps to your own chains, named sets, maps, rich rules). The nftables reading was compared with real `nft` output in containers, and firewalld with real connections in containers.
- More request input is followed in Python, JavaScript/TypeScript, Java and Scala: more web frameworks, database, file and HTTP libraries, and functions handed to a runner.
- Fixed: Java `ProcessBuilder` whose program is changed after it was made (`pb.command().add(0, x)`, `set(0, x)`, `command(list)`, a list changed after `new ProcessBuilder(list)`) fails `--fail-on HIGH`; `command("ping", x)` and `.redirectErrorStream(true)` on a fixed program are quiet. Python: a command call held under another name by `a, b = os.system, 1`, `run = subprocess.check_output` with `shell=True`, and a function defined inside the route that is handed request input are followed. Redaction keeps names such as `Cafe::Face` and `C::D`. The privacy page says that Slack, Telegram and the JSON webhooks keep addresses and take out secrets only.
- Changed: request input that is used as a file path, or as the address the server fetches, is now HIGH in Go, PHP and Ruby, as it already was in Python and JavaScript, so `--fail-on HIGH` fails on it. Java gets a new rule for a fetched address that is traced to a request; its file paths were HIGH already. Findings not traced to a request keep their rating. Quiet now: `filepath.Join(root, filepath.Clean("/"+x))`, digests, paths with every `/` taken out, `..` resolved by hand, records looked up in Rails, and addresses whose host the program wrote or set. On 14 public projects read for this (Gitea among them), 14 findings became HIGH: 7 are real (three holes) and 7 are false alarms. Expect to review these before you make the gate required.
- New: `vorwatch block` prints a rule for one route and one kind of attack, for nginx, fail2ban, Cloudflare, ModSecurity, Apache or Caddy. In nginx you can also put it in: log-only first, then blocking, with an end date and undo. This is the one exception to "alert only", and it is off by default. A rule checks one place, the request line (default) or one header (`--in`): attacks elsewhere, including a request body, pass (docs/BLOCK.md).
- New: `vorwatch hits` matches code findings with your own nginx, Apache or Caddy access logs and lists the ones whose route is being probed, one severity step higher. Off until `VORWATCH_HIT_LOGS` is set; read only, nothing is blocked or sent. Reads routes of Express, Flask, Django, Laravel, Rails, Spring and Go. A probe is not a breach, and rewritten paths may not match. Tested on made-up apps and planted logs; run by hand once on a live internet server (2026-12-30), where the probe found had been written into a separate test log.
- New: `vorwatch iam` also reports accounts nobody has used for 90 days, authorised keys without an account or without a name, keys in the places `sshd_config` names, and SSH sign-in without a second step. It reads files only.
- New: `vorwatch check` tells you when an account signs in over SSH from a network not seen before, when a password sign-in follows failures from many addresses, and when the sign-in log suddenly grows or goes quiet (`LOGIN-WATCH`). Alerts name the network, not the full address. `vorwatch logins` shows the details on the server. Turn it off with `VORWATCH_LOGIN_WATCH=false`.
- Changed: alerts about root sign-ins and the sign-in log (`NEW-ROOT-SIGNIN`, `LOG-WATCH`, `SIGNIN-SUMMARY`) name the network, not the full address, when they are sent by email, chat or webhook. The log on the server keeps the full address. Alerts about web requests, blocklists and your own rules still name the address, so it can be blocked.
- New, off by default: `vorwatch backup` checks the backups your own tool makes: how old they are, whether your important paths are in them, who can read the key or password file, and whether this server could delete them. restic is supported in full, tarsnap and borg in part, and any other tool by a folder or a marker file. `vorwatch backup test-restore` restores a few files to a temporary folder, compares and cleans up, only when you run it. It never makes, changes or deletes a backup. restic and borg were run for real on local repositories, Tarsnap with stand-in programs only.
- The dashboard's Coverage page shows the last backup check.
- New: `vorwatch cloud domain` checks the domains you list as your own: the end date and status of the registration, aliases (CNAME) and name servers that lead to names that do not exist, CAA and DNSSEC. It reports a takeover risk and never tries one. Off until `vorwatch cloud on domain-rdap` (asks data.iana.org and the registry) and `domain-dns` (asks your DNS resolver). Tried live on one healthy domain; the problems were found on stand-in servers only.
- `vorwatch cloud domain` can also read end dates over WHOIS for registries without RDAP (`vorwatch cloud on domain-whois`), and ask a host name that leads to GitHub Pages or S3 whether anything is set up there (`domain-web`, one plain HTTP request to your own name). What cannot be told is reported as not checked. Tried on stand-in servers only.
- `vorwatch cloud dns` also reads MX records, follows SPF includes and redirects (names that do not exist, more than 10 lookups) and reads more of DMARC (`sp`, `pct`, two records). A name under a domain is covered by that domain's DMARC record, so it is no longer reported.
- DKIM keys are also checked daily, when `dns-mail` is on and you name your selectors.
- The DNS client has one time limit for a whole question, refuses answers that belong to another question, and can use a resolver with an IPv6 address.
- New, off by default: `vorwatch jobs` looks at the scheduled jobs you name: systemd timers, cron lines, scripts in `/etc/cron.daily` and the like, and files a job touches after a good run. It says when a job is switched off, did not start when it was due, failed, or is passed over by cron without a word. It reads only.
- New: `vorwatch exposed`, also part of `check`, names databases and admin panels the internet can reach: PostgreSQL, MySQL, Redis, MongoDB, Elasticsearch, memcached, the Docker API, phpMyAdmin, Adminer, pgAdmin, mongo-express, Grafana and Jenkins. It reads this server's own ports, firewall and Docker ports. Nothing is contacted and no sign-in is tried.
- New: `vorwatch fix-pr` shows the version bumps of the fix plan as a diff and, on your command, opens them as a GitHub pull request. Off by default. It never merges, never writes to an existing branch and runs no project code. Requirements files, `package-lock.json`, `pom.xml`, .NET project files, Gradle version catalogs and exact pins in `pyproject.toml` (the last two only where no lockfile exists); other lockfiles are listed with the command. Code fixes drafted by a model are not built. Run once on a throwaway private GitHub repository; otherwise tested against a local stand-in.
- Fixed: `cloud explain` and `opinion` now set a reply limit (some servers cut answers off at 256 tokens without one), wait and try again when the model answers HTTP 429 or 503 (so does `ai-scan`), show the server's reason when a request fails, and say so when an answer is empty or cut off.
- New: a method call is followed into the object's class in another file, from declared types, constructor calls, factories, parent classes and interfaces, in Python, JavaScript/TypeScript, Java, C#, Go, PHP, Ruby, Kotlin and C++. A same-named method of another class is no longer taken for it. The scan takes longer: on one project each, Python went from 27 to 33 seconds, Go from 12 to 15, PHP from 4.5 to 7. It is not a compiler: what a list or map holds, and object types in Rust, Swift and Scala, stay unknown.
- JavaScript and TypeScript: request input is followed in more common shapes. Helpers that are handed the request or read the address bar, callbacks that run at once, typed request parameters, Hono, Koa and Vue Router input, file and HTTP libraries by their import, `spawn` with a shell, whole SQL statements on any handle, and pages sent with `new Response`. Text a page already shows, put back as HTML, is in the extra tier.
- The scripts in `.vue` and `.svelte` files are read by the code scan.
- Python: more request shapes are followed. Tornado, aiohttp, Bottle, the standard library's web server and AWS Lambda input, `self.request` in class views, upload names, HTTP sessions and async clients, `create_subprocess_shell`, and unescaped pages from Django, FastAPI, aiohttp and Tornado.
- Fewer false alarms in JavaScript: a page that reloads its own address, `startsWith` checks around a file path, and one-slash redirect checks are quiet.
- New: data-flow readers for Rust, Swift and Scala, and a deeper one for Kotlin. They follow request input through functions, files, lambdas, `if let` and `guard`, match arms and blocks used as a value, and stop at bound values, fixed lists, number types and path checks. In Rust, traced paths, redirects and pages are in the extra tier (`--extra-tier`): they were noisy on projects we had not seen.
- Fixed: Ktor `respondText` without an HTML content type is no longer reported as a page.
- New: `vorwatch reach` follows calls from your Python, JavaScript, TypeScript, Go, Rust, Ruby and Java code through the installed libraries, and prints the chain that leads into an affected function. It tells a sure chain from one that matches by method name only. With `vorwatch cloud on fix-commits` it reads the affected functions from the fix commit when an advisory lists none, as most do. Off by default; nothing is run.
- CocoaPods: public pods are also compared with the CVE records OSV.dev ties to a source repository and tag, not only with Swift advisories. The scan names the public pods it could not compare. Needs the `cocoapods-specs` service, off by default.
- New: libraries copied into a project are checked: 17 C libraries by the version in their header, 14 browser libraries by the line at their top. No new service: names and versions go to api.osv.dev as before. On 16 libraries not used while building it, scored once, matching by version found 387 of 421 CVE and version pairs, up from 257, with 2 wrong both times. The yardstick was NVD's product ranges; many OSV.dev records come from NVD, so this shows how well the records are read, not that NVD is right.
- Fixed: `libwebp` before 1.3.2 (CVE-2023-4863) is reported. CVE records tied to a repository are now also compared by the version numbers inside them, as OSV.dev does not return a record it could only half convert.
- CloudFormation, ARM and Bicep: functions, conditions, loops and modules kept in files next to the template are worked out with the default parameter values. Parts a condition switches off are counted, not reported. Registry modules and remote templates are never fetched; they are counted as not checked. Parameter files are not read.
- Helm: charts are rendered by a built-in reader (helpers, `tpl`, loops, subcharts and their values), so far fewer templates are listed as not fully checked. Only `values.yaml` is used. A template it cannot render is read line by line as before, and that is said.
- Fixed, CloudFormation: templates with `!If` or `!Sub` in some layouts were not read at all; `HttpTokens: required` is no longer read as a secret; an unknown setting is no longer called missing.
- Fixed, Bicep: a resource marked `existing` is no longer reported.
- New: alerts to Gotify, Mattermost, Matrix and Zulip, and a ping to Healthchecks or Uptime Kuma when `vorwatch check` ends. Each is off until `vorwatch cloud on NAME`. Alert text is redacted first, and redirects are not followed. Tested against local stand-in servers only, not against the real services.
- Mattermost webhook, Healthchecks and Uptime Kuma push addresses, Gotify key headers and Matrix access tokens are masked in reports and alerts.
- New: `vorwatch send splunk`, `elastic` and `datadog` send findings to your own tools, and `vorwatch send sonarqube` writes a SonarQube import file. All off by default, tried against local stand-ins only.
- New: `vorwatch send defectdojo` uploads findings to your DefectDojo, and `vorwatch send issues` files them as GitHub issues, without duplicates and at most 5 a run unless you set more. Both are off by default, have `--dry-run`, and refuse redirects; public repositories are refused unless you name them. Tested against local stand-ins only.
- Passive web checks can also look at your own public sites: list the host in `VORWATCH_PROBE_OWN_HOSTS` and the https address in `VORWATCH_PROBE_URLS`. Off by default. One GET per address, certificate verified, no redirects followed, private addresses refused. Active checks stay loopback only.
- New: `vorwatch data` finds 30 more kinds of numbers: identity, tax, health and social insurance numbers of 25 more countries and regions, UK driving licences, US DEA prescriber numbers, vehicle (VIN) and phone (IMEI) numbers. A check digit is verified where the number has one, and most need their name in the file. These new number types are proven on made-up data only.
- New: `vorwatch data` reads the columns of CSV files, JSON records and SQL dumps: names, birth dates, addresses, health data, ethnicity, belief or orientation, passport and driving licence numbers, bank accounts, pay, IP addresses and exact locations. Most count only beside people's names or e-mail addresses. Bitcoin addresses are found too.
- Changed: `vorwatch data` reports one or two national numbers only when their name stands close before one of them.
- `parity/model_check.py` runs `cloud explain`, `ai-scan` and `opinion` against your own model on made-up samples, and can save a dated record.
- Changed: weak forms of some rules moved to the extra tier, after reading their findings on public projects the rules were not tuned on: more than 70% were false. They are SQL text built from a value not traced to a request (Go, PHP, Ruby), Python file paths and pages reached through another function, values only local scoring reads as a secret, SQL joined inside `.sql` scripts, committed `.env` files in which nothing looks like a secret, and hard-coded secrets in `testing/` folders, `.Test` projects, `_testing` files and `.stories` files. Input traced straight to the risky call stays in the default tier. Extra-tier findings do not fail the CI gate; use `--extra-tier` to list them and count them at their own severity. SQL findings with no traced request are LOW, so `--fail-on HIGH` passes them even then.
- Fixed: `--fail-on HIGH` passed some traced holes after that move. A Python file path is back in the default tier when request text is handed to a helper unchanged and nothing tests it. Parameters that Laravel and Symfony routes fill, and the messages of gRPC, Connect and Twirp methods in Go, count as request input; route patterns and number types that allow only plain characters are respected.
- Fixed: a NestJS controller that only hands `@Param`, `@Query` or `@Body` to a service was not read, so SQL built in the service passed `--fail-on HIGH`. A query run inside `new Promise(...)` in a helper is followed. Django passes address parts to views as keyword arguments; one that a `urls.py` route lets through as any text (str, path, none or a regex group) is request input. Spring: a getter of a `@RequestBody` or `@ModelAttribute` object (`dto.getName()`) carries its input.
- Fixed: Java reads `\uXXXX` escapes first, so `// note \u000a code` runs the code; the Java reader now does the same. Java 21 type patterns in `switch` (`case Long l when ... ->`) are read. A Java, C#, Go, PHP, Ruby, Kotlin, Rust, Swift, Scala or C file that its reader cannot parse (for example nested deeper than it follows) is now said as not checked, so padding a file can no longer pass the gate quietly.
- Fixed: secrets in more command-line shapes in Tracee alerts, the text of other tools' secret findings (`--with`, pull request comments) and the DefectDojo upload are masked or left out.
- Fixed: a `pull_request_target` workflow that checks out the pull request's head is HIGH in flow-style YAML too.
- Fixed: one package under two spellings (`typing_extensions`, `typing-extensions`) no longer stops the SBOM. `uninstall --purge` run by root keeps another user's own `~/.vorwatch`, with a message. The dashboard download has an overall time limit.
- Fewer false alarms: Laravel `where()` with an array, an address made only from a setting, messages inside a service worker, `${NAME:?message}` in compose files, and labels in translation files named for a locale. Passwords in a file named `tests.py` are in the extra tier.
- Fixed: a Python file path handed to a helper no longer passes `--fail-on HIGH` because of a check that cannot stop `../`: a test of its length, type or ending, `strip()`, `replace("../", "")`, or `normpath` with no test after it.
- New: when request input is handed on through more calls than the code scan follows, `vorwatch ci` says so in a line that starts with `calls not followed:`. The exit code does not change.
- Fewer false alarms: Rails parameters looked up in a written-out list where they are used (`%w[name date].include?(params[:sort])`). Go: struct fields are followed one by one, so a file name checked by a function of the project, a path from `os.CreateTemp` kept in a private field, and a record read from a database are quiet. An unchecked field beside a checked one is still reported. A folder for a temporary file that a request names is now reported.
- Fixed: large Go, PHP, Ruby, Kotlin, Rust, Swift and Scala projects were read many times over, so a scan could meet its time limit, and what it found then differed from run to run. Each file is now read once. On one Go project of about 2,000 files a scan that was cut off at 248 seconds now finishes in about 75, with the same findings each time. As more calls are followed to the end, a large project can show findings it did not show before.
- PHP: a call written with a space before its bracket, `json_encode ($x)`, is read like `json_encode($x)`: escaped output and checks written so are no longer reported, and input asked for so is followed.
- PHP: Yii's `createCommand()` and `findBySql()` are read as SQL, so a Yii action's parameter built into one is found.
- Fixed: in Go, PHP and Ruby projects without a `package.json`, calls were followed only inside one folder, so a controller's call to a model was missed. The project is now the folder with `go.mod`, `composer.json` or `Gemfile`, or else the whole scanned folder.
- Fixed: Java, Kotlin, C#, Rust, Swift and Scala had the same gap. Calls are now followed through the whole project: from the outermost Maven, Gradle or sbt file, `Cargo.toml`, `.sln`, `Package.swift` or Xcode project, or else the whole scanned folder. A call that leaves the folder is followed only when the calling file points to the function, by an import, a package, a module or a written type. Where nothing does, it is not followed and not reported.
- Slower: large Java projects take almost three times as long in the code readers because of this (thingsboard, 5537 files: 34 to 99 seconds, one run). Swift took 34 to 59 seconds on Signal-iOS and Rust 138 to 167 on GreptimeDB; Kotlin and C# changed little, and Scala got faster (194 to 43 on lila). Recall was not measured again. In thingsboard, ktor and Signal-iOS it gave 9 more findings. One reader looked at 8 of them: 4 false, 2 real flows of doubtful risk, 2 not traced.
- Fewer false alarms in Java, Kotlin, C#, Rust, Swift and Scala: a record that a repository or DAO looks up by a visitor's id is not itself request input. In C#, a `Guid` or number that is a parameter, a property or an element of a typed list holds no path and no query.
- More request input is known: FastAPI `Depends()` functions, Django REST framework serializers, `self.kwargs` in Django class views, Micronaut, JAX-RS and Quarkus parameters, a Symfony request under any name, `Yii::$app->request`, CodeIgniter 4 controllers, Go Fiber and Echo getters, tRPC input and `getServerSideProps` in Next.js. `unserialize` from `node-serialize` is a risky call, and Doctrine's `fetch...` methods are read as SQL.
- Fixed: in JavaScript, an address with a fixed host in one function hid request input of the same name in another function. In PHP, a call written on the same line as the function's `{` was not followed.
- Fixed: a `pull_request_target` workflow whose run step fetches the pull request's own commits is HIGH, also without a `ref:`.
- Fixed: `calls not followed:` was not printed when another call handed input to a different argument of the same function. Java now prints it too. It is also in the JSON, the SARIF file and the pull request comment.
- Fixed: with `--online-libs`, findings in copied C libraries, CocoaPods, Pub, Hex and other ecosystems never reached the CI gate, and libraries more than 7 folders down were not looked at. Libraries that could not be looked up now give exit code 3, where the gate passed before.
- Fixed: `uninstall --purge` deleted a file of yours in the data folder when its name ended like one of ours (`team-findings.txt`). Such files are kept now.
- More secrets are masked: passwords on the command lines of `htpasswd`, `openssl`, `ldapsearch`, `smbclient` and `aws configure set`, tokens in web addresses, and text saved with a decision.
- Fewer false alarms: a secret setting that nothing sets is in the extra tier when the repository leaves the environment to a file the operator brings and no service unit, running program or settings file shows it. Also quiet: file names cleaned by `pathvalidate` or Django, redirects in Rails 7.0 and later unless other hosts are allowed, and Go replies typed as something other than a page.
- Parity: a row that rests on a saved live run drops to basic when the code changed after that run. Attack paths, alert delivery, Cloudflare posture and ticket creation are basic until they are run again.
- AWS Lambda in Python: a function of any name that takes `event` and `context` is read, not only one with "handler" in its name.
- Fewer false alarms: `os.getenv("DB_PASSWORD", None)` and `process.env.X ?? null` say that a setting may be left out, so it is listed with the LOW ones; Ruby lookups in a fixed table kept with `||=` are quiet.
- Changed: a GitHub-owned action pinned to a tag is listed by default again, as LOW. It fails the CI gate only with `--fail-on LOW` or a `LOW` limit in the gate file.
- `vorwatch explain` knows the tags of extra-tier findings.
- Ruby and PHP: fewer false alarms on real applications. Rails redirects to route helpers, records and checked hosts are quiet; SQL text built only from the program's own state (no request input, no function parameter) moves to the extra tier; PHP's own `count()` is no longer read as a method of the class; `in_array(..., true) ? $x : 'word'`, anchored `preg_match` checks that reset the value, `$_FILES[...]['tmp_name']`, `print_r(..., true)` and a driver's own `parent::prepare()` are quiet. Secrets: example and template files, PHP translation arrays and a database's stock password in a test service are not in the default tier.
- Fixed: `uninstall --purge` as root deleted all of `/etc/vorwatch`, also files Vörwatch did not make. It now deletes its own settings and keeps the rest.
- PHP: `match` arms and ternary branches are read as results and their tests are not; named arguments, constructor values and framework request getters are followed; a page that prints the Host header moves to the extra tier.
- Fewer false alarms, by cause, checked by hand on ten public projects. Ruby: SQL text another method returns, ternary tests, route parts in `link_to`. PHP: table names held in a property, `generateUrl`, a database layer's `escape()`. Go: prepared statements and query builder conditions. Python: Django's checked host, a query string after an own address, `safe_join`, listed choices and ids in FastAPI routes; a value made by a function that only got the whole request moves to the extra tier. Secrets: labels in translation folders, database addresses in sample and test files and of a CI job itself.
- Current GitLab token formats (longer, with dots, and the deploy, runner and other prefixes) are found, masked, and read whole by the live key check.
- Fixed, stalls: thousands of comparison signs in JavaScript, long chains of assignments in eight languages, and thousands of findings in one file no longer take minutes.
- Fixed, stalls: crafted Go, Java and PHP files no longer hold up a scan.
- Fixed, stalls: crafted Kotlin, Swift, Scala and Rust files, and a named pipe in the scanned folder, no longer hold up a scan. A pipe under any name, and a code file that takes more than 30 seconds, are named in the report as not checked, and the rest of the scan goes on.
- Fixed: the CPAN advisory list may grow to 32 MB (it is 7.2 MB, the limit was 8). A download that is cut short, refused or not the list says so, and is no longer kept for a day.
- Fixed: Rust files with a byte order mark, and Kotlin, Scala and Swift files with old Mac line ends, are followed like any other file.
- Helm: LOW hardening results from rendered chart templates (no seccomp profile, a writable root filesystem and the like) moved to the extra tier. MEDIUM and HIGH results, and all results from plain manifests, are listed as before.
- Fixed: Google Cloud projects without Cloud SQL databases are read as having none, not as an error, and an answer that cannot be read is named with its reason. Tested with stand-in answers only, not yet against a live project.
- The Rust, Kotlin, Swift and Scala readers skip files that request input cannot reach, so projects that are not web applications scan faster.
- Fixed: secrets in pull request comments and in commands Tracee records are masked.
- Fixed: a sign-in log too large to read in full raises an urgent alert, as a sign-in may have been missed.
- New: `install.sh --with-dashboard` downloads a preview build of the dashboard for Linux x86_64 or aarch64 and checks its SHA-256 first. Nothing is downloaded without that option.
- The VS Code extension has a README, a licence file and an icon. It is in the Visual Studio Marketplace as [Vorwatch findings](https://marketplace.visualstudio.com/items?itemName=vektor-memory.vorwatch-findings).
- `install.sh` warns when a git copy of Vörwatch is in a folder the checks read.
- Fixed: a DigitalOcean account without databases no longer gives an error in the posture check.
- Dashboard: pages reuse the results until a file changes, so they open faster.
- Fixed, dashboard: a scan file over 4 MB was called damaged and its numbers were shown as 0. It is now named as too large and not loaded, with a dash instead of a number.
- Alerts for new root sign-ins by SSH key, su or console (urgent) and first sudo use per account; repeats in a daily summary.
- Mark lines in rule tests (`expect`, `clean`, `known-miss`); new `vorwatch userflow test`.
- `vorwatch:ignore` comment with a reason for code findings; counted and listed, never for secrets.
- SARIF lists ignored findings as suppressed.
- Propagator records for your own data-flow rules.
- `vorwatch agents`: risky MCP settings and AI agent APIs open to the network, also in `check`.
- Fixed, agent checks: hostile settings files and swapped-in pipes no longer stall a run; key-shaped names are hidden; more plain-http and TOML forms are seen.
- Fixed, ignore comments: the CI gate uses them only with `VORWATCH_IGNORE_COMMENTS=true`, never in a pull or merge request, and lists what they set aside; data-flow records only add flow.
- Fixed, alerts: a failed urgent email is retried without repeating every alert; an allow entry hides only its own finding; over `VORWATCH_FIM_LIST_MAX` (450) further changed files are summarised by folder.
- Fixed, install: folders another user owns or can write are refused; uninstall keeps files it did not install.
- `vorwatch agents` also reports unpinned npx packages, authentication switched off and local network listeners.
- Fixed: ignore comments inside heredocs and raw strings are not honoured; `--purge` also removes old data folders and copies of the shadow file.
- Fixed, false alarms: Flask `send_file` answers, `Number.parseInt`, a choice between two fixed words, PHP `(int)(...)` and your own escaper function.
- More data flow: `export * as name`, and Python `getattr`, lambda and dictionary calls.
- `vorwatch probe` caps response headers and pages; `vorwatch-deepsecrets history` caps git memory (`VORWATCH_DEEP_GIT_MB`, not on Windows).
- File watch hashes files in batches. `allow.txt` and `VORWATCH_URGENT_ALSO` match a file change only by full path, `folder/` or `FILE-WATCH` text.
- More data flow: nested destructuring, `then`, `for of`, `Promise.all` and server actions in JavaScript; PHP code after a function is read on its own.
- More code and config checks in Java, Go, Kotlin, Scala, PHP, C#, Ruby, Swift, Rust, Docker and CI files, including XML parsers open to outside entities.
- Fixed: model calls name the client, which some providers require.
- Personal data: `vorwatch data` also finds card security codes, card stripe data and US routing numbers, and says when a card number is in several files; values are not printed.
- More data flow in JavaScript, Python and PHP; `vorwatch reach` also matches Rust function names; template and IaC checks resolve more values.
- Fixed: a quoted secret written over several lines is masked wherever text is redacted.
- Fixed, upgrades: `vorwatch install` replaces the cron line an older copy wrote for the same data folder (else both ran every time); `install.sh` and `sudo vorwatch` keep using a `~/.vorwatch` an earlier version made, instead of a new empty folder; log rules get `VORWATCH_AUTH_LOG`, `VORWATCH_RULE_LINES` and `VORWATCH_ADDRESS_LABELS`, and `vorwatch fleet` gets `VORWATCH_FLEET` and `VORWATCH_FLEET_KEY`, from the config; file-watch lines are no longer doubled when run as a user.
- Fixed, false alarms found on real web applications: query builders that hold only their own text, redirects after your own allow-list check, translated labels read as passwords, digests used only as cache keys, images that only build a package. Guessed passwords in tests, examples and man pages move to the extra tier.
- Fixed: a Go file using MD5, SHA-1, DES, RC4 or `math/rand` for a secret ended the code check for all remaining files.
- Fixed: small files made of blank lines, open comments or open brackets no longer hold up a scan. `vorwatch ci` leaves the runner's own packages out of the library check.
- Fixed: `sudo vorwatch baseline` recorded the `authorized_keys` of the person who typed `sudo`, not root's. Run it once more after the update.
- New: `vorwatch fix-plan` prints a suggested upgrade per library. It runs nothing; the commands have not been run against real package managers.
- Changed: Kubernetes and workflow checks read YAML properly; files they cannot read are said to be not fully checked.
- Changed: `vorwatch ci` lists confident secrets in test, document and example files as LOW.
- New: `vorwatch reach` notes whether listed affected functions are used (Python, JavaScript). None of 486 real npm and PyPI records checked listed any, so it rarely helps yet.
- New, optional: an offline advisory database (`vorwatch-osvdb sync`, then set `VORWATCH_OSV_DB`). Compared with online lookups on a small sample; the full OSV download is not yet tried.
- Fixed: `vorwatch fix-plan` runs from the `vorwatch` command, and with the offline database both it and `vorwatch reach` read advisories from it.
- New: secrets inside zip and tar files, in git history and in base64 are found; bare 40-character keys and `.pgpass` passwords are masked.
- New: starter code rules, a Kotlin data-flow reader, CPAN advisories (off by default), optional Helm rendering (compared with the real Helm on made-up samples), more personal data types and more checks of your own web pages.
- Fixed: a crafted file with an unclosed string or comment no longer stalls the code check; a secret in PHP `define()` is found.
- Fixed: Kubernetes settings written as `yes` or `on` are reported; CPAN findings are kept when another check cannot run, and need no OSV.dev; `uninstall --purge` keeps a linked data folder written with a trailing slash.
- Fixed: the GitLab template no longer reports GitLab's own job token.
- New: the CI templates work without a release by fetching one pinned commit; a GitHub Issues ticket template.
- Fixed: the Docker audit no longer drops checks when a field is empty, CVSS 3 advisories get a level, card numbers followed by another number are found, and more missed flows in your own data-flow records are reported.
- Fixed: `vorwatch install` keeps your own cron lines that mention `vorwatch check`.
- Fixed: `uninstall` removes only the cron lines `vorwatch install` wrote. Other users' crontabs are never changed.
- Fixed: `uninstall --purge` deletes only data folders Vorwatch made (marked `.vorwatch-data`). Folders from older versions are kept.
- Fixed: privileged pods behind a byte-order mark or written as `yes` or `on` are reported.
- Fixed: `VORWATCH_OFFLINE` accepts `1`, `yes` and `on`; a bad offline database record is refused at sync; a named Twilio key and a web token in JavaScript are listed by default; `reach` says unknown for a computed `require`.
- Fixed: `uninstall --purge` keeps source checkouts, linked folders and other cron lines that only mention Vorwatch.
- A check that did not run no longer reads as clean: `vorwatch ci` exits 3 when something was not read (`--allow-incomplete` passes it), and the report says "not checked" in place of zero.
- Fixed: deleted secret files are found in git history, a request value sent straight back is reported, a failed rootkit scan is said and retried, and watching no critical files is a warning.
- Fixed: masking of common secret names and token shapes now runs on every alert channel, including Slack, Telegram, webhooks, email and syslog. It works by pattern and can miss secrets. A failed send is tried again, shown by `vorwatch status`, and no longer mutes the urgent email.
- Fixed: VS Code and the SARIF file no longer show an incomplete scan as clean; an upgrade keeps your baseline and does not alert on Vorwatch's own files.
- Dashboard: long finding lists are paged and filtered; the report lists the top 50; sign-in refuses an unknown origin; a table cell cannot carry live HTML.
- Fewer false alarms in the Go, PHP and Ruby "maybe" rules. A private key or written password in docs, example or test files is now LOW, so it no longer fails a HIGH gate; vendor key formats stay HIGH.
- Fixed: setup no longer reports success when nothing is scheduled; a config or report folder you cannot use is said plainly.
- Hostile repositories: code under the report folder, in tracked vendor folders, in UTF-16 or with a stray NUL byte is now read; a repository's git settings can no longer hide history or run a hook; skipped or partly read files are said. The GitHub template checks a side branch with the default branch's helpers and decisions.
- Secrets: more token formats; fewer alerts on examples, placeholders and settings that only describe a secret; tokens in file names are hidden in reports.
- Moved to the extra tier: a GitHub-owned action pinned only by tag; private keys, written passwords and URL passwords in test, example and documentation files (these now rank LOW); code findings under docs, examples, samples and demo folders. Folders named spec, testdata, fixtures and __mocks__ are no longer read by the web code rules.
- New checks: XML readers left open to outside entities (Java, Kotlin, Scala; default tier). Extra tier: folder checks by text prefix, one-pass removal of `../`, archive extraction without a filter, archive entry names used as paths.
- Fixed: SBOM no longer crashes on `renv.lock`, `cpanfile.snapshot` or `Podfile.lock`; `projects` no longer files other folders' findings under one project; `fleet export` creates the folder; `doctor` reads VORWATCH_CONFIG.
- Server checks: port, account and critical file alerts are said once, not every 15 minutes; a firewall that is off and a weak sshd setting are no longer missed; one check runs at a time. Deep JSON, a very large change in git history and control codes in file names no longer crash a scan, hide later commits or erase output lines.
- New: secrets inside one level of base64 and inside zip and tar files are found; `vorwatch libs --sbom FILE` checks a CycloneDX file; `*.deps.json`, `gems.locked`, cabal and stack lock files are read.
- New, off by default: `vorwatch sbom --online` looks up missing licences at api.deps.dev, and the certificate log check also asks api.certspotter.com. The installer places the dashboard when a built one sits next to it.
- Fixed: a tiny hostile tar or zip file can no longer stall or bloat the secrets scan; long blank runs in cabal and stack files are quick; a full disk keeps every state file.
- Server checks: one new account is one alert; ports open to every address are reported on servers without ufw.
- Fixed: `DB_PASS`/`PGPASS`-style values and Hugging Face and npm tokens are masked; a sample-looking user name no longer hides a real password in a URL; a large file that is only partly checked says so; code under `api`, `routes`, `pages` and `controllers` folders stays in the default tier.
- Fixed: SARIF, reports, the evidence bundle, fleet exports and webhook messages no longer carry many forms of secrets in clear; remaining gaps are listed in the README.
- `SPEC-ATTRIBUTION.txt` credits the CrossVul data (CC BY 4.0) behind the JavaScript call list, and is installed with it.
- Server and cloud checks: a full disk is said, not read as a change; an empty cloud answer is not clean; `VORWATCH_DIR` wins over the config file; setuid programs under /home are walked once a day; sshd `Include` patterns are read under the right folder. `vorwatch ci` runs its helpers side by side.

- Also: `vorwatch ticket-close`, `vorwatch userflow` (your own data-flow records), OpenVEX import and `renv.lock`, `Podfile.lock` and `cpanfile.snapshot` readers.
- Opt-in commands: `vorwatch deep-secrets` (git history and image layers), `vorwatch reach` (which vulnerable packages your code imports) and `vorwatch gobin` (module versions inside Go programs).
- A library scan that could not fetch the detail of some advisories now says how many.
- Fixed: alert text could keep passwords written as `NAME=value`, and a token cut at the length limit could be sent. Crafted files could hide findings or stall a scan. Alerts over the ticket limit are no longer lost.
- Fixed: four search expressions could take minutes on a crafted file. TLS connections now state TLS 1.2 as the lowest version.
- Your own code rules can also say what a match must or must not be inside, what a metavariable must contain, and match statements with others in between (docs/RULES.md).
- 106 more read-only cloud posture checks for AWS, Azure and Google Cloud. Tested against mock answers only, not tried on live accounts.
- Package behaviour checks: installed JavaScript and Python package files are read, never run, for signs such as secrets sent to a collector address.
- Dashboard sign-in through your own reverse proxy (off by default; loopback only; active team members only). Tried with nginx password sign-in on one machine, not with an OIDC or SAML proxy.
- A reusable pull request review workflow to copy, and a "Scan workspace" command and inline notes in the VS Code extension. The workflow has run on a real GitHub pull request; the extension has run inside VS Code on Windows only.
- Cross-file tracing also follows Python star re-exports, src/lib layouts, function aliases and request values returned by a JavaScript helper.
- Your own checks, written as data (`vorwatch checks`, docs/CHECKS.md), `vorwatch doctor`, and a Checks page in the dashboard.
- Hardening: a scanned repository cannot run programs through its git settings or send writes through links; a config file owned by another account is not run as root. `sudo vorwatch` on an install kept in your own folder now runs as you, and `install.sh` makes root the owner of the config, readable by your group.
- The report starts with what is open now; alert counts are labelled as alerts logged. SSH password sign-in being enabled is reported. Debian and Ubuntu get an `apt-get install --only-upgrade` command to copy. The system package check now asks about every package and reads every page of answers. On Debian and Ubuntu it asks by source package, so libraries such as libssl3 are no longer missed.
- New-user fixes: `vorwatch check --now` repeats the daily scans after a fix; the report lists world-writable files and open ports and ends with what to do next; `vorwatch fix` gives one command per package at the highest version needed, including where an advisory lists several fixed versions; the setup questions run the first baseline and cron as root; a first check fetches advisory details and end-of-life dates several at a time.
- New, off by default: a signed webhook, Google Chat, Jira tickets and GitHub issues (`vorwatch-notify-more`); the live key check covers 13 more providers; untried CI files for Bitbucket, Azure Pipelines, Jenkins and CircleCI.
- `vorwatch tracee`: optional alerts from the event log of Aqua Tracee, which you install and run yourself (see docs/TRACEE.md). Off by default, alert only.
- Your own code rules: `vorwatch rules test|run`, and `VORWATCH_CUSTOM_RULES` adds them to the application scan (see docs/RULES.md).
- More Kubernetes checks: privilege escalation, seccomp, volume types, probe hosts, Secrets in environment variables, wider RBAC, namespaces with no Pod Security Standard.
- `vorwatch ci --ignore-unfixed`: a library problem with no fixed version is reported but does not fail the job.
- A known malicious Trivy (0.69.4 to 0.69.6) is not used for scanning. Asking its version still runs it once.
- Projects with no lockfile: exact versions are now read from `requirements-*.txt`, `setup.py`, `setup.cfg`, `package.json`, Gradle scripts and version catalogs, and Python eggs. Ranges and missing versions are listed as not checked. Nothing is run or looked up.
- More lockfiles: Bun, Dart, Elixir, Swift, sbt, Julia, `pylock.toml`. Conan packages are listed and reported as not checked (no advisory source).
- `vorwatch sbom`: SPDX 2.3 output, saved images (`--image`), system packages, dependency links, hashes, SPDX licence ids and more licence sources.
- `vorwatch image`: Wolfi and Chainguard, and images that have only an Alpine or Debian version file.
- An installed Trivy adds to `libs`, `image` and `sbom`: results are de-duplicated and marked as found by Trivy.
- Fixed: `sudo vorwatch cloud on NAME` could leave the switch file unreadable to your own user and cron, which blocked every outside call. It is now always readable (switches only, no secrets), and `install.sh` repairs an existing one.
- A page load chosen by an AI tool in a stdio-only server is now medium, not high: visitors cannot send it.
- `vorwatch report --json` now includes the posture counts.
- An unreadable image layer is refused cleanly on Python 3.14.
- Stopping an application scan no longer leaves worker processes behind.
- Fixed an endless loop on some C headers, and one slow file can no longer push a scan past its time limit.

One release after 0.16.0. It holds the work that was numbered 0.17.0 to 0.19.0 and the five "next" sets. Alert only.

### Added

- Second secret pass: more token formats, typed declarations, fallback values, registry and sign-in files.
- New, off by default: `vorwatch keycheck` asks a key's own provider whether it still works.
- Second secret pass: also looks for Docker config `auth` values, one-time password seeds in `otpauth://` addresses, `ApiKey` authorization headers, and names with `passphrase` or `_PASS`. These are guesses, in the extra tier. On one half of the CredData repositories (used for development) they added 46 true and 1 false finding, a very small gain.
- `vorwatch ai-scan FOLDER`: your own model reviews your code. Off until `cloud on ai-code` (another machine also `ai-code-remote`), and nothing is sent without `--send`. It shows the files and a cost estimate first, removes comments and recognised secrets (for a model on another machine, all longer strings; both prices are required there), limits files and spend, and does not resend unchanged files. Results are a separate tier that raises no alerts. In our test with `deepseek-v4.1-flash` a whole-file review found much more than the rules and also raised several times more alerts, many still there after the fix. That test used public code the model may have seen in training. A local model was not tested.
- The application scan is much faster. It keeps results per file and reads only changed files again, uses more than one processor, and runs at low priority. The default time limit is 300 seconds.
- Unpacked Node.js and Go runtimes are no longer read as your code. The report says which folders were not read.
- Dockerfile findings point at the instruction, not the comment above it. Better reading of pip settings, unquoted firewall ports and account-wide IAM permissions.
- JavaScript and TypeScript: request input is followed through express, koa, Nest, Next, Lambda and browser code (`vorwatch-jsflow`). Findings where input is only a function's parameter are in the extra tier.
- JavaScript and TypeScript also report shell commands built from a function argument, and writes along a path of keys that can reach `Object.prototype`. Recursive merges of keys are in the extra tier: they were as common in fixed code as in vulnerable code.
- `vorwatch engines`: lists Trivy, Hadolint, Checkov, Gitleaks, Semgrep and Opengrep. Those you installed add their results, each naming the engine and rule. It ships none of them, and installs one only when you run `vorwatch engines install` (pinned versions and checksums, asks first).
- Terraform checks follow variables, tfvars, locals and local modules, and cover more AWS, Azure and Google Cloud resources. Kubernetes checks cover more Pod Security Standards and RBAC settings.
- More Terraform and Dockerfile rules. Some are in the extra tier, listed with `--extra-tier` like lower-precision code results.
- Code results have two tiers. Lower-precision ones move to an extra tier: always counted, shown with `--extra-tier`.

- `vorwatch quantum`: post-quantum key exchange on your SSH server and local https sites, certificate types and expiry. Read only, information only.
- Posture checks, a record of every outside call, offline mode, SBOM and SARIF (earlier unreleased work).
- `vorwatch triage false-alarm`: mark a false alarm and, only with `--report FILE`, write a redacted report to send yourself. Nothing is sent.
- `benchmarks/exposure/`: a small synthetic benchmark of exposure ranking.
- `vorwatch triage`: one ranked list, with known-exploited (KEV) and optional EPSS ranking.
- `vorwatch iam`, `k8s`, `runtime`, `image`, `verify`, `inventory`, `onboard`, `ci`, `fleet export|view`.
- Code rules for 13 more languages, and cross-file following of request input (Python; JavaScript in part). Coverage for JavaScript, TypeScript, Go, PHP and Ruby is **basic**: expect missed problems. None of the benchmarks measures these languages.
- Ruby: fewer false SQL alerts. `find(params[:id])`, hash forms of `find_by!` and `where.not` are no longer reported; text built into a query still is.
- C, C++ and C# are followed through functions and files (`vorwatch-cflow`, `vorwatch-csflow`), as Java is. Fixed: a Java finding from the value follower could stop the code check (severity spelling).
- `vorwatch data` (personal data in files), `export`, `notify` (Slack, Telegram, webhook, syslog).
- `vorwatch cloud`: Hetzner, DigitalOcean, AWS, Azure, GCP and DKIM checks.
- CI templates and an editor view (`vscode/`).
- Dashboard: team sign-in with viewer, operator and admin roles (off by default), a Servers page for fleet reports, and setting a finding aside.
- Container images: Debian, Ubuntu, Alpine and RPM packages. Fedora and Amazon Linux advisories are off until `vorwatch cloud on rpm-advisories`. On Fedora, Amazon Linux and SUSE hosts, pending security updates are read from the local dnf, yum or zypper cache.
- Libraries: `pom.xml`, `Directory.Packages.props`, .NET project files and `pyproject.toml` are now read.
- Maven: versions now also come from BOM imports, project modules and the Maven and Gradle caches. `vorwatch cloud on maven-central` (off by default) fetches missing parent and BOM files.

- CI: `vorwatch ci` can scan only changed files, report only problems not in a baseline, post a pull or merge request summary (`--comment`, off unless given, your token, recorded in the ledger), write an SBOM and VEX file, install a secrets pre-commit hook and set up the CI job in one line. Fixed: a private key spread over lines was missed by the repository secrets scan.

- `vorwatch confirm` (opt-in, loopback, HEAD/GET), `opinion` (patch to a file, never applied), `evidence`, `import-strix`, and a coding-agent skill for reading findings. Idea credited to Strix (Apache-2.0).

- `vorwatch-mcp`: a read-only MCP server for your findings, coverage, history and evidence report, locally or over SSH (`docs/MCP.md`).

- App check, alert only and read only:
  - A file root runs, or a folder in root's PATH, that another account can change. MEDIUM when that account already has sudo, else HIGH.
  - Environment, `.npmrc`, `.netrc`, `.pgpass` and `.git-credentials` files with secrets that every account can read.
  - Private-looking notes tracked in the git repository behind a web folder, including ones deleted on disk. Git is not run.
  - Submodule git configs are checked for credentials.
  - Request history now gives the date of the last successful download. No client addresses.
- Fewer false alerts: a plain user name (or one with an empty password) in a git URL is not a credential; missing values in code that nothing runs or serves are in the extra tier; the "more findings not listed" line stays in the tier it counts.

- Secrets: the second pass now scores name and value pairs locally (weights fitted on half of Samsung CredData). `vorwatch ci` now runs the second pass and lists its confident results (LOW in test folders). Measured figures are in the README.
- `vorwatch posture` and the daily check also run a second secret pass (`vorwatch-secrets2`) and image, download and release integrity checks (`vorwatch-artifactscan`). Fixed token formats are reported as usual; name-and-value guesses, weaker formats and test folders are in the extra tier. Neither was measured for precision on real projects.
- `vorwatch cloud api aws|azure|gcp|hetzner|digitalocean`: the account checks over the provider's API, no vendor tool. Off until switched on. AWS and Azure have connected live, with most rules untested on real resources; Google Cloud connects; DigitalOcean answered on an account with nothing to judge, and Hetzner refused the token tried.
- `vorwatch image` also reads OCI layout tars. Tried on test files only.
- `vorwatch pr-comment`: comment text from a SARIF file. It prints; it posts nothing.

- Secrets in schedules, service units and logs that every account can read.
- Files that root's scripts load (`source`, `.`, unit `EnvironmentFile`) that another account can change.
- Terraform: remote modules already downloaded by `terraform init` are followed; unpinned remote modules are listed with `--extra-tier`.
- Fixed: large results were sometimes reported as "did not finish", or errors missed (shell pipe under `pipefail`).
- Fixed: the second secret pass is much faster and no longer lists public analytics beacon tokens.
- Fixed: many new application-scan notes raise one summary alert. The pull request comment template writes the comment when problems are found.

### Projects and attack paths

- `vorwatch projects`: results, grade and merge gate for each project folder, monorepos included. `vorwatch check` saves them with a trend point; `vorwatch ci` prints one line per project.
- `vorwatch schedule add NAME --project FOLDER`: the scheduled report for one project, with its trend.
- Dashboard: Projects page (grade, gate, trend) and Attack paths page (internet, port, service, weakness). A link no scan showed is drawn dashed as "not known".

### Changed where the sets overlapped

- One triage tool. One record of judgements: `decisions.json` (`vorwatch triage ignore|decide|import-vex`). The text ignore file is gone; CI reads `vorwatch-decisions.json` from the repository.
- Set-aside findings no longer alert.
- One cloud helper and one set of switches. Every new outside service is off until switched on, including `k8s live` and EPSS.
- Offline mode counts when set only in `vorwatch.conf`, and also blocks direct library and end-of-life lookups, `probe` and SSH `fleet`.
- Cross-file analysis has a time and memory limit (20 s inside the app scan, 8 MB of source) and says what it skipped.
- Fixed: a typed TypeScript assignment from the request was not followed into `exec`.

### Measured

Held-out halves, default / with `--extra-tier`: OWASP BenchmarkPython 78.8 / 85.9; OWASP BenchmarkJava 87.5 / 87.5; NIST Juliet Java 79.7 / 89.0; NIST Juliet C/C++ 62.9 / 80.8; NIST Juliet C# 76.4 / 91.3. **Vorwatch's rules were tuned on all five of these benchmarks.** The held-out half shares code templates with the development half, so these are not independent results or detection rates for your code. Details and losses: `docs/BENCHMARKS.md`.

### Tested (2026-12-23)

- All Python tests on Windows (Python 3.10) and Ubuntu 24.04 in WSL (Python 3.12, from a Linux folder).
- Rust tests on Windows: 37 passed.
- Server sandbox (aarch64): 56 checks passed, including upgrade from 0.16.0 and rollback; the live install and cron were unchanged. 0.16.0 was never committed to this repository, so that upgrade cannot be repeated from git.
- WSL end to end with a packed install in a temporary folder, offline: check, triage, ignore, report, onboard, ci. No outside call was recorded.
- Cross-file pass on the system Python libraries, 20 s limit: about 305 MB peak memory, most files skipped and reported.

- Fixed: `baseline` and `check` no longer wait at a hidden `sudo` password prompt.
- Coverage notes raise one summary alert; the detail is in the report and in Coverage. Large data JSON is not config-checked, and large login records are read in full.
- The first posture check after an upgrade raises one summary line. Files put in place by `install.sh` are not reported as tampering while they match its record.
- Vorwatch no longer reports its own processes as running from a temporary folder.

### Not verified

- Installed on one server (aarch64), where it runs from cron. A sandbox run on that server covered the checks, upgrade from 0.16.0 (not in git history) and rollback; `install.sh` and cron were also run in WSL (`tests/linux-e2e.sh`). New-user runs were also made in Ubuntu 24.04 and Debian 12 containers (x86_64). `vorwatch engines install` has not been run on it.
- AWS and Azure have connected live, with most rules untested on real resources; Google Cloud connects; DigitalOcean answered on an account with nothing to judge, and Hetzner refused the token tried. One real Slack message and one real test email were sent with the helpers (2026-12-27); no real call to Telegram or EPSS was made. Kubernetes ran on a local kind cluster only. The GitHub Actions and GitLab templates have run on hosted runners; VS Code on Windows only.
- Container images: the only real one tried was one public Docker Hub image, by registry pull. OCI tars were tried on test files only, registry sign-in on mocks, signature checks with cosign 3.1.7 on Windows against public signed images and release files.
- TLS and local-socket syslog.
- Ranking scores and confidence are judgements, not measured rates.
- The data check and the Hetzner, DigitalOcean and DKIM checks run only when you call them.

- Evidence report in text, Markdown and a printable HTML document (CLI and dashboard Reports page): plain-language summary, top actions, findings, not checked, fixes and accepted risks.
- The weekly email digest now carries that report (HTML, text part, Markdown attached); same switches and outbound record.
- `vorwatch schedule`: daily, weekly, monthly, quarterly or cron schedules with per-recipient content and format, filters, quiet hours and email, Slack, Telegram, webhook or folder delivery. Run by `vorwatch check`.

### Fixed after first-time-user testing

- `vorwatch-check` and `vorwatch-exporter` find the data folder the installer sets up, instead of assuming `/var/lib/vorwatch`.
- `vorwatch-check`, `vorwatch-exporter` and `vorwatch-notify-chat` no longer fail on text the terminal cannot show.
- The node version check no longer starts a PM2 daemon where none was running.
- `--help` only prints help. Unknown commands and options do nothing and exit 2.
- A lookup that failed, was switched off or never ran is listed as not checked, never as clean; failures exit nonzero.
- A pull request is scanned with the base branch's helpers, decisions file and baseline.
- SBOM and posture checks search your configured folders. `vorwatch app` results reach triage, evidence and MCP.
- `vorwatch taint` reports inline request handlers. `install.sh --defaults` asks nothing.
- Text from files, advisories and models no longer stops a command when the terminal, pipe or locale cannot show a character or a file name is not UTF-8 (`tests/test_output.py`).

### Known

- Going back to 0.16.0 brings back its habit of starting a PM2 daemon where none was running.

### Line notes and active site checks

- `vorwatch ci --annotate` adds notes on added lines of a pull or merge request, beside the summary. Off unless given. Posted from a PC to a private test repository; not tried inside GitHub Actions or on GitLab.
- `VORWATCH_PROBE_ACTIVE=true` adds GET-only open redirect, CORS, echo and debug-page checks for your listed loopback sites. Off unless set.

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
- README example output now uses a fictional IP address.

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
  now write to `/var/log/vorwatch-actionable.log`, which your own fail2ban
  jail can read. Vorwatch does not ban anything.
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
  Report (GTG-50014, GTG-50020, GTG-50021, GTG-20006, GTG-10007).

## [0.9.1] and earlier
- See git history — no changelog was kept prior to 0.10.0.
