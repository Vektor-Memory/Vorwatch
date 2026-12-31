# Vorwatch threat model

## What Vorwatch is
An alert-only security checker that runs on your own server or in CI. It reads system state, application code,
dependencies and, when you turn it on, cloud settings. It tells you what it found. It does not block traffic,
except through a rule an administrator puts into nginx, Apache or Caddy with `vorwatch block` (off by default, [BLOCK.md](BLOCK.md)).
Such a rule checks one place, the request line (default) or one header, never the body. `vorwatch fix-pr`, also off by default and only
run by hand, can add a branch and a pull or merge request to a repository you name.

## What we protect
- The server it runs on: it must not become a way in.
- The secrets it reads: they must not end up in alerts, logs, reports or third-party services.
- The honesty of results: a check that failed or was skipped must never look clean.

## Who we assume might attack
- Someone who can put files where Vorwatch scans (a repository, pull request, dependency, container image or web folder).
- An ordinary local user on the same server trying to gain root through Vorwatch.
- Someone who can reach the dashboard.
- A hostile or broken remote service that answers a lookup or alert call.

Out of scope: an attacker who already has root, or control of the machine you run it from.

## Where untrusted input enters
| Input | Risk to check |
|---|---|
| Scanned source, config and lockfiles | stalls, crashes, hidden findings, code execution |
| Package install scripts, images, archives | path traversal, decompression bombs, running their code |
| Git history | oversized objects, odd file names |
| Logs (web, auth, runtime events) | forged lines, injection into reports |
| Responses from advisory, cloud and alert services | malformed data, redirects, over-trust |
| Dashboard requests and proxy sign-in headers | sign-in bypass, cross-site requests, injection |
| Custom rules and add-on checks | they run with Vorwatch's rights: treat as trusted code only |

## Rules we hold ourselves to
A break of any of these is a bug. Please report it.

1. Vorwatch's own readers never run scanned code. They read it as text or parse it.
2. Scans have limits on time, size and depth, and should say when a limit cut a scan short. Not every helper has a time limit yet (`vorwatch reach` limits only its call following, `VORWATCH_REACH_SECONDS`).
3. Common secret names and token shapes are masked in what is shown or sent, including reports, SARIF, the evidence bundle and fleet exports. Masking works on patterns, so a secret written in an unusual way gets through. Known gaps in masking: a bare 40-character AWS secret key with no label and no key ID beside it; `alerts.log` and the state files stay unmasked on the server; `vorwatch report` needs python3 to mask and prints unmasked, with a warning, without it.
4. Outside calls made by Vorwatch are listed (`vorwatch cloud list`) and can be switched off. Scanners you installed yourself are separate programs, and Vorwatch cannot block what they send.
5. The config file is shell code. It is used only if it belongs to root or to the person running Vorwatch and others cannot write it.
6. The dashboard only listens on a loopback address. Sign-in through a proxy header is off by default.

## Severity guide
| Level | Example |
|---|---|
| Critical | remote code execution, or root from an unprivileged user |
| High | secret sent or logged in clear; sign-in bypass; a crafted file that hides findings |
| Medium | a crafted file that stalls or crashes a scan; misleading "clean" result from an ordinary failure |
| Low | noisy false alarm; unclear message |

## Known limits
- Findings come from rules and public advisory data; absence of a finding is not proof of safety.
- Many languages use pattern rules without data-flow tracing.
- Cloud checks and several integrations are tested on mocks only.
- No outside security review has been done.
- A failing alert channel is tried four times, with 26 seconds of waits plus time-outs, before the next one; several dead channels delay the urgent email.

## Reporting a problem
Report privately: on this repository's Security tab, choose "Report a vulnerability". Please do not open a public issue for a security problem.
