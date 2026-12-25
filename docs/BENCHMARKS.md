# Benchmarks

Measured 2026-12-25 on earlier 0.17.0 code, on a Windows desktop with Python 3.13.3. Some scanning files have changed since, and not all runs used the same version. The kit is in [`benchmarks/`](../benchmarks); `benchmarks/results/` holds these runs, with the SHA-256 of every file measured.

## Read this first

**Vorwatch's rules were tuned on all five of these benchmarks.** The held-out half shares code templates with the development half, so these are not independent results or detection rates for your code. On real vulnerabilities the rules were not tuned on, the default tier finds very little: 0.9% of 218 JavaScript and TypeScript CVEs on the exact line, and 2.3% to 7.3% of CrossVul PHP, Ruby and JavaScript pairs. See the README.

Code results have two precision tiers. The default shows the higher-precision ones. The extra tier is always counted and is shown with `--extra-tier`; it finds more, with more false alarms in some categories.

Coverage for JavaScript, TypeScript, Go, PHP and Ruby is **basic**: expect missed problems. None of the benchmarks measures these languages.

## Held-out figures

Score is true positive rate minus false positive rate, averaged over categories.

| Held-out half | Default | With `--extra-tier` |
|---|--:|--:|
| OWASP BenchmarkPython | 78.8 | 85.9 |
| OWASP BenchmarkJava | 87.5 | 87.5 |
| NIST Juliet Java | 79.7 | 89.0 |
| NIST Juliet C/C++ | 62.9 | 80.8 |
| NIST Juliet C# | 76.4 | 91.3 |

## Where Vorwatch loses

Figures here are over all cases.

- BenchmarkPython: unsafe deserialisation scores 0; weak hash scores 0 in the default tier.
- BenchmarkJava: weak hash 69 and weak crypto 75.
- Juliet C/C++: path traversal 48, memory release 59, buffer errors 66 (with 3.6% false alarms), command injection 79.
- Juliet C#: cleartext 47. Juliet Java: null dereference 0, path traversal 77.
- In the default tier, Juliet divide by zero and integer overflow score 0 (Java, C/C++, C#), as does null dereference (C/C++, C#).
- Package reading: against the package list of Trivy 0.77.0, all 6 of django's packages were read, and 9 of kafka's 11 (Vorwatch lists 110 names and versions for kafka).
- Older Python does worse: BenchmarkPython held-out was 58.9 on Python 3.10, where some files cannot be parsed.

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

## Exposure ranking

Whether a finding in reachable code is ranked above one in dormant code, on small made-up servers written by this project. Pair accuracy: `tune` 1.000 (18 pairs), `check` 1.000 (12), `final` 0.844 (16). Severity alone scores 0.5. It is not a rate for real servers; see [`benchmarks/exposure/README.md`](../benchmarks/exposure/README.md).

## Not measured

Accuracy on your own code, other scanners, library advisory accuracy, timing on a small server, cloud checks against real accounts. No other tool's scores are published here.
