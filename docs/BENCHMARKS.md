# Benchmarks

Measured 2026-12-23 on snapshots of the 0.17.0 source tree (the runs used two code versions). 0.17.0 is not yet released.

## Read this first

**Vorwatch's rules were tuned on all five of these benchmarks.** The held-out half shares code templates with the development half, so these are not independent results or detection rates for your code. We have no independent accuracy benchmark yet.

Code results have two precision tiers. The default shows the higher-precision ones. The extra tier is always counted and is shown with `--extra-tier`; it finds more, with more false alarms in some categories.

Coverage for JavaScript, TypeScript, Go, PHP and Ruby is **basic**: expect missed problems. None of the benchmarks measures these languages.

## Held-out figures

Score is true positive rate minus false positive rate, averaged over categories.

| Held-out half | Default | With `--extra-tier` |
|---|--:|--:|
| OWASP BenchmarkPython | 78.8 | 85.9 |
| OWASP BenchmarkJava | 87.5 | 87.5 |
| NIST Juliet Java | 79.7 | 89.0 |
| NIST Juliet C/C++ | 63.0 | 81.0 |
| NIST Juliet C# | 76.4 | 91.3 |

## Where Vorwatch loses

Figures here are over all cases.

- BenchmarkPython: unsafe deserialisation scores 0; weak hash scores 0 in the default tier.
- BenchmarkJava: weak hash 69 and weak crypto 75.
- Juliet C/C++: path traversal 48, memory release 59, buffer errors 68, command injection 79.
- Juliet C#: cleartext 47. Juliet Java: null dereference 0, path traversal 77.
- In the default tier, Juliet divide by zero and integer overflow score 0 (Java, C/C++, C#), as does null dereference (C/C++, C#).
- Package reading: none of django's 6 packages were read, and 9 of kafka's 11, against Trivy's list.
- Older Python does worse: BenchmarkPython held-out was 58.9 on Python 3.10, where some files cannot be parsed.

## Method

The benchmark kit is not in this repository. It calls the same rule and follower functions as the app scan, without the app scan's time limits, on a Windows desktop with Python 3.13.

## Not measured

Real-world accuracy, other scanners, library advisory accuracy, timing on a small server, cloud checks against real accounts. No other tool's figures are published here.
