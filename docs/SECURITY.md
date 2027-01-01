# Security

## What it is for

Early signs of trouble and exposed mistakes on a Linux server you run. It alerts. It does not prevent.

## Threat model

Who we assume might attack, the rules we hold to and how to report a problem: [THREAT-MODEL.md](THREAT-MODEL.md).

| Concern | Handling |
|---|---|
| Vorwatch damaging the server | It does not ban, block or repair. It writes its own data, config, cron entries and log rotation |
| Config used to run code | The config is shell code. It is used only if owned by root or you and not world writable |
| Another user planting links in the data folder | As root it refuses a data folder owned by another user |
| Other users reading results | Files are created with a restrictive umask. `baseline` copies passwd and shadow with mode 600 |
| Data leaving the server | Switches, offline mode and a call record. See [CLOUD-AND-PRIVACY.md](CLOUD-AND-PRIVACY.md) |
| Dashboard access | Loopback only, random token or team passwords, optional TOTP, Host header check, HttpOnly and SameSite=Strict cookie. A signed-in operator can only write set-aside decisions and team work notes; a team admin can also enable or disable add-on checks |

It is not designed to survive an attacker who already has root. Such an attacker can edit Vorwatch, its baseline or its alerts.

## Known limits

- The first baseline accepts what is already there, including anything already compromised.
- Checks run on a schedule. Short-lived activity between runs can be missed.
- Run as a normal user and it cannot see other users' processes.
- Code rules are narrow and miss things. Python newer than the server's Python gets only the simpler rules.
- `vorwatch app` also has pattern rules for PHP, Go, Ruby, Java, Kotlin, Scala, C#, Swift, Rust, C, C++, shell and Dart. Those rules follow input only inside one function of one file. All but shell and Dart are also read by a data-flow reader that follows calls into other functions and files.
- The Kotlin, Rust, Swift and Scala readers know the common web frameworks (Spring, Ktor, Javalin; actix-web, axum, Rocket, warp; Vapor, Hummingbird; Play, Akka and Pekko HTTP, http4s, Scalatra). They do not infer types and do not read macros, trait or implicit dispatch, or state kept in other objects. In Rust, traced paths, redirects and pages are in the extra tier. Input from mobile apps is followed only for Android intents.
- Pattern rules also cover PowerShell, Windows batch, Perl, Lua, R, Julia, Tcl, Groovy, Visual Basic .NET, VBScript and VBA, classic ASP, Objective-C, Elixir, Erlang, Clojure, SQL dialects, F#, OCaml, Haskell, Nim, Crystal, Apex, Solidity, ColdFusion, Pascal, GDScript and Zig. They look at one line at a time and do not prove that outside input reaches it. Most have a handful of rules, and their false alarms have not been measured on real code for most of these languages. `vorwatch doctor` lists which languages are read by data-flow and which by pattern rules.
- Exposure ranking can be wrong: unusual start paths, code baked into container images or uncommon tunnels can make live code look unused.
- SQL built from a function's parameter (Go, PHP, Ruby), Python pages built in another function, and Python file paths that another function gets after the text was changed, tested or handed to another call, are in the extra tier: not listed by default and not counted by the CI gate. A real hole of that shape is missed unless you use `--extra-tier`, and the SQL ones are LOW there.
- "Served" proof covers files the web server hands out, not application routes.
- Attack paths are likely chains, not proven ones.
- Rootkit signs are a short list. Install rkhunter or chkrootkit for signature scans.
- The dashboard uses plain http on loopback. Cookies are shared between ports on one host name, so do not run untrusted local web servers on the computer you browse from.
- Syslog over udp or tcp is not encrypted.
- Cross-file following of request input covers Python, Java, C, C++, C#, Go, PHP, Ruby, Kotlin, Rust, Swift and Scala, and JavaScript in part. Object types come from declarations and constructor calls, not from a compiler. In Kotlin, Rust, Swift and Scala a call into another folder is followed only when an import, a module, or a type written in the calling file says which function it is; an object reached through another one (`state.users.find()`) usually is not. It has limits and can miss flows.
- Detection of real vulnerabilities is low. On 218 real JavaScript and TypeScript CVEs the default tier flagged the exact line for 14.2% (38.5% with `--extra-tier`), a set later rules were partly tuned on; on 219 CVEs nobody had studied, in six languages, 5.5% (14.2%). See [BENCHMARKS.md](BENCHMARKS.md). Ranking scores are judgements.
- A system package with no advisory listed is not proven safe. OSV.dev had nothing for Debian 11's glibc on CVE-2026-136270, although the flaw reaches back to glibc 2.2. Older releases may get no advisory or no fix.

## Not verified for 0.17.0

- Installed on one server (aarch64), where it runs from cron. Upgrade from 0.16.0 and rollback were run in a sandbox there and in WSL; 0.16.0 is not in git history, so that run cannot be repeated from this repository. New-user runs were also made in Ubuntu 24.04 and Debian 12 containers (x86_64).
- The dashboard runs on Linux: a static aarch64 build is installed on one server.
- Tried live: Kubernetes checks on a local kind cluster, the Cloudflare posture check on a real zone, a connection to the Google Cloud API (the project at hand refused all four reads on 2026-12-30), and pull request line notes posted from a PC to a private test repository (not from inside GitHub Actions).
- Tried live in part: the AWS API check (account reads, and the regional reads in one region), the DigitalOcean check (an account with nothing to judge) and the Azure API check (empty subscription, no errors). Their other rules are untested on real resources. One real Slack message and one real test email were sent with the helpers. Not tried: Hetzner (the token was refused), Telegram, EPSS, the Bitbucket, Azure, Jenkins and CircleCI templates, VS Code on Linux and macOS, the Trivy database merge and the Checkov install. Registry pull was tried on one public image only.
- TLS and local-socket syslog are untested.

## Reporting a problem

Report security problems privately: on the repository's Security tab, choose "Report a vulnerability". Do not open a public issue for them.
