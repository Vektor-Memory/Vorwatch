# Benchmarks

Measured on a Windows desktop with Python 3.13.3. The five accuracy benchmarks were measured on 2026-12-29 on commit b65cf58; the three Juliet suites were measured again on 2026-12-31 with a new split into halves. Package reading, exposure ranking and the Older Python figure were not remeasured: they date from 2026-12-25, on earlier 0.17.0 code. `bin/vorwatch-sbom` was missing from the measuring machine (removed by antivirus), so the code digests differ from those of a full checkout; it is not a scanning file. The kit is in [`benchmarks/`](../benchmarks); `benchmarks/results/` holds these runs, with the SHA-256 of every file measured.

## Read this first

**Vorwatch's rules were tuned on all five of these benchmarks.** The held-out half shares code templates with the development half, so these are not independent results or detection rates for your code. On real vulnerabilities the rules were not tuned on, the default tier finds very little: 14.2% of 218 JavaScript and TypeScript CVEs (measured 2026-12-30) on the exact line, and 2.3% to 3.6% of CrossVul PHP, Ruby and JavaScript pairs. These two sets are no longer independent: rules were added on 2026-12-29 after studying one half of them. On the other half the OpenSSF figure is 15.2% of 112 CVEs. On 219 2026 CVEs that nobody had studied, in six languages, it is 5.5% (Semgrep `p/default`: 6.4%). See the README.

Code results have two precision tiers. The default shows the higher-precision ones. The extra tier is always counted and is shown with `--extra-tier`; it finds more, with more false alarms. Without that option it does not fail the CI gate.

Coverage for JavaScript, TypeScript, Go, PHP and Ruby is **basic**: expect missed problems. None of the benchmarks measures these languages.

## Held-out figures

Score is true positive rate minus false positive rate, averaged over categories.

| Held-out half | Default | With `--extra-tier` |
|---|--:|--:|
| OWASP BenchmarkPython | 88.1 | 94.7 |
| OWASP BenchmarkJava | 87.5 | 87.5 |
| NIST Juliet Java | 80.0 | 94.0 |
| NIST Juliet C/C++ | 59.6 | 78.5 |
| NIST Juliet C# | 74.9 | 90.7 |

Until 2026-12-29 the scorer did not match two finding names to the answer files (Python `deserialization`, Java `nullderef`), so both categories
showed 0 although the findings were reported. The higher BenchmarkPython and Juliet Java figures come from that fix, not from better detection.

## Where Vorwatch loses

Figures here are over all cases.

- BenchmarkPython: weak hash scores 0 in the default tier.
- BenchmarkJava: weak hash 69 and weak crypto 75.
- Juliet C/C++: path traversal 48, memory release 59, buffer errors 66 (with 3.6% false alarms), command injection 79.
- Juliet C#: cleartext 47. Juliet Java: path traversal 77.
- In the default tier, Juliet divide by zero and integer overflow and null dereference score 0 (Java, C/C++, C#). These are reliability rules and are kept in the extra tier.
- Package reading: against the package list of Trivy 0.77.0, all 6 of django's packages were read, and 9 of kafka's 11 (Vorwatch lists 110 names and versions for kafka).
- Older Python does worse: BenchmarkPython held-out was 58.9 on Python 3.10 (code of 2026-12-25), where some files cannot be parsed.

## Reproduce

Needs Python 3.13 and git. Run from `benchmarks/`:

```
python -I bench.py owasp-python
python -I bench.py owasp-java
python -I bench.py juliet-java
python -I bench.py juliet-c
python -I bench.py juliet-cs
python -I bench.py deps
python -I exposure/score.py tune
python -I exposure/score.py check
python -I exposure/score.py final
```

The first six fetch third-party sources at pinned commits or checksums into `benchmarks/data/`; none are stored here. The figures on this page were measured on copies fetched earlier and checked against those pins (`--src`), so the download and unzip steps themselves have not been run. The Older Python figure is `owasp-python` run with Python 3.10.

OpenSSF, CrossVul, CredData and CASTLE are scored by separate scripts that are not in this kit.

The kit calls the same rule and follower functions as the app scan, without the app scan's time limits. Method and licences: [`benchmarks/METHOD.md`](../benchmarks/METHOD.md).

## What was tuned on what

| set | how it shaped Vorwatch |
|---|---|
| OWASP BenchmarkPython | techniques were chosen from its patterns |
| OWASP BenchmarkJava | settings and input-following methods were chosen by comparing scores on it |
| Juliet Java, C/C++, C# | the same, on a sample of 100 cases per weakness; per-category results on the full sets were read too |
| django, kafka, curl, efcore, nest (package reading) | gaps found on efcore and kafka were worked on |
| exposure `tune`, `check` | may be used to improve the ranking or confirm a change |
| exposure `final` | not tuned on |

## Rules moved to the extra tier (2026-12-27)

Findings were read by hand from public projects the rules were not tuned on (15 for the first seven rows, 30 for the last three). The limit was set first: a form of a rule moves when more than 70% of at least 10 findings read are false. One reader; some forms were seen in one project only.

| Form of the rule | Read | False |
|---|--:|--:|
| SQL text not traced to a request, Go | 20 | 20 |
| The same, PHP | 20 | 18 |
| The same, Ruby | 14 | 13 |
| Python file path through another function | 20 | 18 |
| Python file path, reported where the helper is called (one project) | 16 | 16 |
| Python page through another function (one project) | 14 | 14 |
| A value only local scoring reads as a secret | 15 | 13 |
| SQL text joined in a `.sql` script (one project) | 11 | 11 |
| A committed `.env` file | 10 | 9 |
| "Hard-coded secret" | 12 | 10 |

For the last two only the weak form moved: `.env` files in which nothing looks like a secret, and hard-coded secrets in test places (7 of the 12, all false). A secret in a `.env` file or in program code still fails the gate.

For the values found by local scoring the labels disagree: on CredData most of the values that moved are marked as real secrets.

Effect on the default tier:

| Test | Before | After |
|---|--:|--:|
| Ten other public projects: code, config and secret findings | 410 | 304 |
| The same: high findings, which fail a build with `--fail-on HIGH` | 169 | 25 |
| BenchmarkPython held-out | 80.4 | 81.0 |
| CrossVul Ruby pairs found | 7.3% | 3.6% |
| CrossVul PHP pairs found | 2.3% | 2.3% |
| CredData secrets found | 14.1% | 13.2% |

The count after includes 41 LOW findings that moved the other way, into the default tier: GitHub-owned actions pinned to a tag. They are true but minor.

BenchmarkJava and CrossVul Go and JavaScript did not change. With `--extra-tier` nothing is lost.

Later the same day a Python file path went back to the default tier when the request text is handed on unchanged and nothing looks at it on the way, and route and remote-call parameters began to count as request input (Laravel, Symfony, Go). The figures above are from before that and have not been measured again.

## Exposure ranking

Whether a finding in reachable code is ranked above one in dormant code, on small made-up servers written by this project. Pair accuracy: `tune` 1.000 (18 pairs), `check` 1.000 (12), `final` 0.844 (16). Severity alone scores 0.5. It is not a rate for real servers; see [`benchmarks/exposure/README.md`](../benchmarks/exposure/README.md).

## Not measured

Accuracy on your own code, other scanners, library advisory accuracy, timing on a small server, cloud checks against real accounts. The only other tool's score on this page is Semgrep's, for the 2026 CVE set above.
