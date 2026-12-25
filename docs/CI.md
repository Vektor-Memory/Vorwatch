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

These templates have not been run on real GitHub or GitLab runners.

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

## Required settings

No release is published yet, so the templates have no download address. The job stops until all three are set.

| Setting | Value |
|---|---|
| `VORWATCH_VERSION` | exact version, checked against the package |
| `VORWATCH_URL` | https address of the `.tgz` made by `npm pack` in the repository root, on a host you control |
| `VORWATCH_SHA256` | `sha256sum` of that file |

To upgrade, change all three together. The URL must be readable without a login.

The scanner comes from this checked download, not from the repository being scanned.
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
- An explicit `--fail-on` applies as well as the file. The CI templates pass `--fail-on` only when
  `VORWATCH_FAIL_ON` is set; leave it empty to let your file allow high findings.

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

## Pull request line notes (GitHub, untried)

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
