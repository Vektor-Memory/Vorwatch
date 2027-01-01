# Vorwatch in CI

Copy one file from `templates/ci/` (in the source repository; not in the npm package):

| Host | Copy `templates/ci/...` to |
|---|---|
| GitHub Actions | `github-actions.yml` to `.github/workflows/vorwatch.yml` |
| GitLab CI | `gitlab-ci.yml` to `.gitlab-ci.yml`, or include it |

Pull and merge requests scan changed files and post a summary comment. The default branch gets a full scan.
The job fails at `VORWATCH_FAIL_ON` (empty means `HIGH`) or above, and also if a scanner did not run.

`VORWATCH_ONLINE_LIBS` is `"false"`, so nothing is sent and the job says "not graded", because library advisories
were not looked up. Set it to `"true"` for a grade. The templates in `ci-templates/` take the same two settings.

The GitHub Actions and GitLab templates have run on hosted runners (2026-12-26): push and pull or merge request. The GitLab merge request comment has not been tried.

## Other hosts (untried)

| Host | Copy `templates/ci/...` to | Pull requests |
|---|---|---|
| Bitbucket Pipelines | `bitbucket-pipelines.yml` | changed files, compared with the target branch |
| Azure Pipelines | `azure-pipelines.yml` | changed files, compared with the target branch |
| Jenkins (Docker Pipeline plugin) | `Jenkinsfile` | changed files, compared with the target branch |
| CircleCI | `circleci-config.yml` to `.circleci/config.yml` | full scan; other branches use the default branch's decisions |

They take the same three required settings, post no comment, and keep the reports with the job.
Each pins the `python:3.12` image by digest and uses no third-party actions, pipes or orbs.
None has been run on its host.

## Which Vorwatch runs

No release of 0.17.0 is published yet. As copied, the templates fetch one commit of the public repository,
`6f081049ddefc9229040a280b8204875b80e2cdc`, and check that the checked-out commit has that hash. The job needs `git` and access to github.com.
The pin does not move: fixes made after that commit are not in it until you change `VORWATCH_COMMIT`.

**The pinned commit is older than this guide.** It has the settings and options the templates use, but not the later
fixes, and it may not behave as the sections below say. To run newer code, change `VORWATCH_COMMIT` in your copy to
the full hash of a newer commit you have checked (40 characters, not a branch or tag name). In `github-tickets.yml`
change the same line. Keep `VORWATCH_VERSION` equal to the `version` in that commit's `package.json`.

Maintainers, after the release commit is pushed: run `python3 parity/repin_ci.py FULL_HASH`, which changes the hash
in `templates/ci/` and in this file. Then edit by hand the "No release is published yet" wording here, in the template
headers and in `README.md`, and remove the paragraph above.

| Setting | Before release (default) | After release |
|---|---|---|
| `VORWATCH_VERSION` | `0.17.0` | exact version |
| `VORWATCH_COMMIT` | full commit hash | ignored once the two below are set |
| `VORWATCH_URL` | empty | https address of the release `.tgz` |
| `VORWATCH_SHA256` | empty | `sha256sum` of that file |

`VORWATCH_VERSION` is checked against `package.json` of what was fetched. Setting only one of URL and SHA256 stops
the job. The package URL must be readable without a login. `VORWATCH_REPO` (https) points at a mirror.

The scanner comes from this checked commit or download, not from the repository being scanned.
These templates are separate from `vorwatch ci --setup`, which commits the helpers into the repository instead.

## Comment token

- **GitHub:** nothing to set up. The job's own token is used, with `pull-requests: write`.
- **GitLab:** add a project access token with the `api` scope as the masked CI/CD variable `VORWATCH_COMMENT_TOKEN`.
  Merge request pipelines on unprotected branches cannot read protected variables, so anyone who can push a branch
  can use this token. Give it the lowest role that can comment and an expiry date. Without it, there is no comment.

## Pull requests from forks

- **GitHub:** the scan runs, no comment is posted, and the reports are in the job's artifacts.
  Do not switch to `pull_request_target`.
- **GitLab:** the pipeline runs in the fork without your variables, so there is no comment.
  Running a fork's pipeline in your project gives its CI file your variables. Read the change first.

## Library tickets (GitHub Issues)

`templates/ci/github-tickets.yml` scans the lockfiles, files an issue for each HIGH or CRITICAL finding and closes it
when a complete scan no longer reports it. It runs the commit in `VORWATCH_COMMIT`, which pins the scanner as the scan templates do. Private repositories only.
At most 5 new issues are filed a run, so a long list arrives over several runs.

Only findings in files of the repository are filed, not packages installed on the runner.

An issue gives the lockfile path from the repository top, for example `app/package-lock.json`. On a server, a path
inside a git checkout starts with the checkout folder's name; elsewhere only the last folder and file are given.
Parts that look like a secret, address or host name are shown as `[redacted]`. A folder or file name that is private
but looks ordinary is shown as it is.

## What the job does not protect against

A pull or merge request can edit the CI file itself. Require review for `.github/workflows/` or `.gitlab-ci.yml`.
`vorwatch-decisions.json` is read from the base branch, so a change cannot set aside its own findings.

## Pinned versions

| Item | Pin |
|---|---|
| `actions/checkout` v7.0.1 | `3d3c42e5aac5ba805825da76410c181273ba90b1` |
| `actions/upload-artifact` v7.0.2 | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` |
| `python:3.12` image | `sha256:6a5147c10864953ec4f0bfb231392018cf6eef451f6226a1355f8009864d4a31` |

## What leaves the job

With `--comment`: problem titles and file paths, to your code host. With `--online-libs` (off by default):
library names and versions, to api.osv.dev. Reports are kept as job artifacts, visible to whoever can see the job.

## Merge gate, grade and licences

The person who owns the CI job sets the gate in a JSON file, kept outside the repository being scanned
(or protected from it), and passes it with `--policy F` or `VORWATCH_POLICY`:

```json
{"max": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 10},
 "known_exploited": true,
 "new_only": true,
 "licences": {"allow": ["MIT", "Apache-2.0", "BSD-3-Clause", "ISC"], "deny": ["AGPL-3.0"], "unknown": "report"}}
```

- `max` is the most open findings allowed per severity; `null` means no limit.
- `known_exploited` needs `--online-libs` (or `--with` results) and the KEV list (`--kev F`).
- `new_only` needs `--baseline F`.
- `licences`: unlisted licences are "not approved", missing ones are "unknown"; `unknown` may be `report` or `fail`.
- GitHub-owned actions pinned to a tag are listed as LOW. They fail the job only with `--fail-on LOW` or a `LOW` limit in `max`.
- An explicit `--fail-on` applies as well as the file. The CI templates pass `--fail-on` only when
  `VORWATCH_FAIL_ON` is set; leave it empty to let your file allow high findings.

Findings in the extra tier (lower precision) do not fail the gate and do not change the grade. The job prints how
many there are and `vorwatch-triage.json` lists them. To make them count, add `--extra-tier` or set
`VORWATCH_SHOW_EXTRA_TIER=true`; each then counts at its own severity. SQL findings with no traced request are LOW, so `--fail-on HIGH` passes them even then.

What `--fail-on HIGH` does with input that reaches a risky call by way of other code:

| Code | Gate |
|---|---|
| Request input traced to SQL or a command, also through a helper, a service or a model | fails |
| SQL built from a route's parameter in a Laravel or Symfony controller, or from the message of a gRPC, Connect or Twirp method in Go | fails, unless the route, the type or a conversion allows only plain characters or numbers |
| Python: request text handed to a helper that opens it as a file, with no condition on it and no other call that takes it | fails |
| The same, with only a check that cannot stop `../`: its length, type or ending, a first `/`, a NUL in it, `strip()`, `lower()`, `replace("../", "")`, or `normpath` and `resolve` with no test after them | fails |
| The same, but the text is changed, tested or handed to another call in any other way, even if that check is not good enough | **passes**: extra tier |
| Python: a page built from request text in a helper | passes: MEDIUM, and extra tier |
| Go, PHP, Ruby and Java: request input as a file path, or as the address the server fetches | fails |
| Go, PHP and Ruby: request input in a redirect or a page | passes: MEDIUM |
| Java: a fetched address that was not traced to a request | passes: MEDIUM |
| SQL built from a function's parameter that no traced request reaches | **passes**: LOW, and extra tier |

A Laravel route is known only when it is in a `routes` folder of the project. A flow the scan cannot follow is not
reported at all, so a passing gate does not prove that there is no hole.

Calls are followed 5 deep in Python, 3 files deep in JavaScript and TypeScript, 3 deep in Go, PHP, Ruby, Kotlin,
Rust, Swift and Scala, and 2 or 4 deep in Java. When request input is handed on further than that, the output has a
line that starts with
`calls not followed:` and names the first function that was not read with it. A call elsewhere that hands input to
other arguments of the same function does not hide the line. The line does not change the exit code. It is also in
`vorwatch-triage.json` (`calls_not_followed`), in the SARIF file as a note, and in the pull request comment. C, C++
and C# do not print it yet.

In Java, Kotlin, C#, Rust, Swift and Scala a call into another folder is followed only when the calling file says which
function it is, by an import, a package or namespace, a module or a written type. Where it does not, the call is not
followed, and no line says so. A record that a `...Repository` or `...Dao` looks up by a visitor's key does not count
as request input; the lookup's own query is still checked. When a project is too large to list in full (8 seconds, or a
limit on files), a `calls not followed:` line says so.

This costs time. In one run on large projects, with only the code readers timed, Java took almost three times as long
(thingsboard at 5b2d31e, 5537 files: 34 to 99 seconds), Swift 34 to 59, Rust 138 to 167, Kotlin 14 to 16 and C# 72 to
74. Scala went from 194 to 43. Allow for it in the job's time limit.

A `vorwatch-policy.json` in the scanned repository can only make the gate stricter. Anything in it that would
loosen the gate is ignored and printed. In a pull request it is read from the base branch. Decisions files can
still set single findings aside, as before; the job prints how many are ignored.

Exit codes: `0` the gate passed, `1` the gate failed, `2` the result is not complete (a scanner, a policy
file, the KEV list or the licence check did not run), `3` incomplete: something was not read (a large or
unreadable file or folder, a broken lockfile). `--allow-incomplete` passes the job when `3` would be the answer.

Grade: E = any critical or known exploited finding; D = any high; C = more than 5 medium; B = 1 to 5 medium;
A = no critical, high or medium. Low and set-aside findings do not count. The job says "not graded" when not
every check ran, including when library advisories were not looked up.

Findings carry CWE and OWASP Top 10 (2021) tags where the rule names the weakness clearly; others have none.

## Pull request line notes (GitHub)

Copy `integrations/github-action/pr-review/vorwatch-pr-review.yml` to `.github/workflows/` in your repository and call it on `pull_request` only, never `pull_request_target`. Pin both values to a full commit SHA. Forks get a job summary and no line notes.

```yaml
on: pull_request
permissions:
  contents: read
  pull-requests: write
jobs:
  vorwatch:
    uses: ./.github/workflows/vorwatch-pr-review.yml
    with:
      vorwatch-repository: Vektor-Memory/Vorwatch
      vorwatch-ref: FULL_SHA
      bin-path: bin
```
