# Vorwatch benchmark results

Written by `bench.py`. Method, limits and licences: `METHOD.md`.

**None of the five accuracy benchmarks is independent: Vorwatch's rules were tuned on all of them.** The held-out half shares code templates with the development half.

Score = true positive rate minus false positive rate, averaged over categories, in points.

## Summary

| benchmark | tool | development | held-out | all | all: caught | all: false alarms |
|---|---|--:|--:|--:|--:|--:|
| OWASP BenchmarkPython 0.1 | Vorwatch default | 82.9 | 78.8 | 81.6 | 85.7% | 4.2% |
| OWASP BenchmarkPython 0.1 | Vorwatch with --extra-tier | 90.1 | 85.9 | 88.7 | 92.9% | 4.2% |
| OWASP BenchmarkJava 1.2 | Vorwatch default | 89.4 | 87.5 | 88.7 | 88.7% | 0.0% |
| OWASP BenchmarkJava 1.2 | Vorwatch with --extra-tier | 89.4 | 87.5 | 88.7 | 88.7% | 0.0% |
| NIST Juliet 1.3 Java | Vorwatch default | 79.4 | 79.7 | 79.5 | 79.5% | 0.0% |
| NIST Juliet 1.3 Java | Vorwatch with --extra-tier | 88.7 | 89.0 | 88.9 | 89.1% | 0.2% |
| NIST Juliet 1.3 C/C++ | Vorwatch default | 62.6 | 62.9 | 62.7 | 63.0% | 0.3% |
| NIST Juliet 1.3 C/C++ | Vorwatch with --extra-tier | 80.9 | 80.8 | 80.9 | 82.3% | 1.4% |
| NIST Juliet 1.3 C# | Vorwatch default | 76.4 | 76.4 | 76.4 | 76.4% | 0.0% |
| NIST Juliet 1.3 C# | Vorwatch with --extra-tier | 91.1 | 91.3 | 91.2 | 91.2% | 0.0% |

## Where Vorwatch loses

Categories scoring under 90 on all cases, with `--extra-tier` / default.

- OWASP BenchmarkPython 0.1: cmdi 86 / 86; deserialization 0 / 0; hash 100 / 0; ldapi 85 / 85; trustbound 89 / 89
- OWASP BenchmarkJava 1.2: crypto 75 / 75; hash 69 / 69; ldapi 89 / 89; pathtraver 89 / 89; trustbound 87 / 87; xss 89 / 89
- NIST Juliet 1.3 Java: divzero 87 / 0; intoverflow 72 / 0; null 0 / 0; pathtraver 77 / 77
- NIST Juliet 1.3 C/C++: buffer 66 / 66; cleartext 88 / 88; cmdi 79 / 79; divzero 81 / 0; format 88 / 88; intoverflow 77 / 0; ldapi 88 / 88; memfree 59 / 59; null 78 / 0; pathtraver 48 / 48
- NIST Juliet 1.3 C#: cleartext 47 / 47; divzero 89 / 0; intoverflow 81 / 0; null 82 / 0
- Dependencies, django: 6 of 6 packages Trivy lists were not read.
- Dependencies, kafka: 2 of 11 packages Trivy lists were not read.

## OWASP BenchmarkPython 0.1

Run 2026-12-25. Windows 11, AMD64 Family 25 Model 33 Stepping 2, AuthenticAMD, 12 logical CPUs. Python 3.13.3. Vorwatch 0.17.0, code digest `5abfb89d84f71cc4`.

1230 cases. Vorwatch scan 10 s. Files or problems skipped: 0.

| category (all cases: caught % / false alarms %) | Vorwatch default | Vorwatch with --extra-tier |
|---|--:|--:|
| cmdi | 100.0 / 14.3 | 100.0 / 14.3 |
| codeinj | 100.0 / 0.0 | 100.0 / 0.0 |
| deserialization | 0.0 / 0.0 | 0.0 / 0.0 |
| hash | 0.0 / 0.0 | 100.0 / 0.0 |
| ldapi | 100.0 / 15.4 | 100.0 / 15.4 |
| pathtraver | 100.0 / 3.9 | 100.0 / 3.9 |
| redirect | 100.0 / 4.8 | 100.0 / 4.8 |
| securecookie | 100.0 / 0.0 | 100.0 / 0.0 |
| sqli | 100.0 / 0.0 | 100.0 / 0.0 |
| trustbound | 100.0 / 10.5 | 100.0 / 10.5 |
| weakrand | 100.0 / 0.0 | 100.0 / 0.0 |
| xpathi | 100.0 / 0.7 | 100.0 / 0.7 |
| xss | 100.0 / 8.6 | 100.0 / 8.6 |
| xxe | 100.0 / 0.0 | 100.0 / 0.0 |

## OWASP BenchmarkJava 1.2

Run 2026-12-25. Windows 11, AMD64 Family 25 Model 33 Stepping 2, AuthenticAMD, 12 logical CPUs. Python 3.13.3. Vorwatch 0.17.0, code digest `5abfb89d84f71cc4`.

2740 cases. Vorwatch scan 32 s. Files or problems skipped: 0.

| category (all cases: caught % / false alarms %) | Vorwatch default | Vorwatch with --extra-tier |
|---|--:|--:|
| cmdi | 91.3 / 0.0 | 91.3 / 0.0 |
| crypto | 74.6 / 0.0 | 74.6 / 0.0 |
| hash | 69.0 / 0.0 | 69.0 / 0.0 |
| ldapi | 88.9 / 0.0 | 88.9 / 0.0 |
| pathtraver | 88.7 / 0.0 | 88.7 / 0.0 |
| securecookie | 100.0 / 0.0 | 100.0 / 0.0 |
| sqli | 93.8 / 0.0 | 93.8 / 0.0 |
| trustbound | 86.7 / 0.0 | 86.7 / 0.0 |
| weakrand | 100.0 / 0.0 | 100.0 / 0.0 |
| xpathi | 93.3 / 0.0 | 93.3 / 0.0 |
| xss | 89.4 / 0.0 | 89.4 / 0.0 |

## NIST Juliet 1.3 Java

Run 2026-12-25. Windows 11, AMD64 Family 25 Model 33 Stepping 2, AuthenticAMD, 12 logical CPUs. Python 3.13.3. Vorwatch 0.17.0, code digest `5abfb89d84f71cc4`.

14912 cases. Vorwatch scan 54 s. Files or problems skipped: 0.

| category (all cases: caught % / false alarms %) | Vorwatch default | Vorwatch with --extra-tier |
|---|--:|--:|
| cleartext | 96.8 / 0.0 | 96.8 / 0.0 |
| cmdi | 97.3 / 0.0 | 97.3 / 0.0 |
| crypto | 100.0 / 0.0 | 100.0 / 0.0 |
| divzero | 0.0 / 0.0 | 90.8 / 3.6 |
| format | 97.3 / 0.0 | 97.3 / 0.0 |
| hash | 100.0 / 0.0 | 100.0 / 0.0 |
| header | 97.3 / 0.0 | 97.3 / 0.0 |
| intoverflow | 0.0 / 0.0 | 71.9 / 0.0 |
| ldapi | 97.3 / 0.0 | 97.3 / 0.0 |
| null | 0.0 / 0.0 | 0.0 / 0.0 |
| pathtraver | 77.0 / 0.0 | 77.0 / 0.0 |
| redirect | 97.3 / 0.0 | 97.3 / 0.0 |
| securecookie | 100.0 / 0.0 | 100.0 / 0.0 |
| sqli | 97.3 / 0.0 | 97.3 / 0.0 |
| weakrand | 100.0 / 0.0 | 100.0 / 0.0 |
| xpathi | 97.3 / 0.0 | 97.3 / 0.0 |
| xss | 97.3 / 0.0 | 97.3 / 0.0 |

## NIST Juliet 1.3 C/C++

Run 2026-12-25. Windows 11, AMD64 Family 25 Model 33 Stepping 2, AuthenticAMD, 12 logical CPUs. Python 3.13.3. Vorwatch 0.17.0, code digest `5abfb89d84f71cc4`.

36321 cases. Vorwatch scan 106 s. Files or problems skipped: 0.

| category (all cases: caught % / false alarms %) | Vorwatch default | Vorwatch with --extra-tier |
|---|--:|--:|
| buffer | 69.4 / 3.6 | 69.4 / 3.6 |
| cleartext | 87.5 / 0.0 | 87.5 / 0.0 |
| cmdi | 78.6 / 0.0 | 78.6 / 0.0 |
| crypto | 100.0 / 0.0 | 100.0 / 0.0 |
| divzero | 0.0 / 0.0 | 90.0 / 8.7 |
| format | 88.3 / 0.0 | 88.3 / 0.0 |
| hash | 100.0 / 0.0 | 100.0 / 0.0 |
| intoverflow | 0.0 / 0.0 | 82.4 / 5.7 |
| ldapi | 88.3 / 0.0 | 88.3 / 0.0 |
| memfree | 58.8 / 0.0 | 58.8 / 0.0 |
| null | 0.0 / 0.0 | 78.2 / 0.0 |
| pathtraver | 48.0 / 0.0 | 48.0 / 0.0 |
| weakrand | 100.0 / 0.0 | 100.0 / 0.0 |

## NIST Juliet 1.3 C#

Run 2026-12-25. Windows 11, AMD64 Family 25 Model 33 Stepping 2, AuthenticAMD, 12 logical CPUs. Python 3.13.3. Vorwatch 0.17.0, code digest `5abfb89d84f71cc4`.

11696 cases. Vorwatch scan 26 s. Files or problems skipped: 0.

| category (all cases: caught % / false alarms %) | Vorwatch default | Vorwatch with --extra-tier |
|---|--:|--:|
| cleartext | 47.3 / 0.0 | 47.3 / 0.0 |
| cmdi | 94.6 / 0.0 | 94.6 / 0.0 |
| crypto | 100.0 / 0.0 | 100.0 / 0.0 |
| divzero | 0.0 / 0.0 | 89.3 / 0.0 |
| format | 94.6 / 0.0 | 94.6 / 0.0 |
| hash | 100.0 / 0.0 | 100.0 / 0.0 |
| header | 94.6 / 0.0 | 94.6 / 0.0 |
| intoverflow | 0.0 / 0.0 | 80.8 / 0.0 |
| ldapi | 94.6 / 0.0 | 94.6 / 0.0 |
| null | 0.0 / 0.0 | 81.8 / 0.0 |
| pathtraver | 94.6 / 0.0 | 94.6 / 0.0 |
| redirect | 94.6 / 0.0 | 94.6 / 0.0 |
| securecookie | 100.0 / 0.0 | 100.0 / 0.0 |
| sqli | 94.6 / 0.0 | 94.6 / 0.0 |
| weakrand | 100.0 / 0.0 | 100.0 / 0.0 |
| xpathi | 94.6 / 0.0 | 94.6 / 0.0 |
| xss | 94.6 / 0.0 | 94.6 / 0.0 |

## Dependency package reading

Run 2026-12-25. Windows 11, AMD64 Family 25 Model 33 Stepping 2, AuthenticAMD, 12 logical CPUs. Python 3.13.3. Vorwatch 0.17.0, code digest `5abfb89d84f71cc4`.

Reference list: Trivy 0.77.0. Counts of name and version pairs; this is not advisory accuracy.

| project | read by Vorwatch | in reference list | in both | Vorwatch s |
|---|--:|--:|--:|--:|
| django | 0 | 6 | 0 | 0.2 |
| kafka | 9 | 11 | 9 | 0.2 |
| curl | 10 | 10 | 10 | 0.0 |
| efcore | 258 | 224 | 224 | 0.9 |
| nest | 1471 | 1471 | 1471 | 0.1 |

## Code measured

The code digest covers all of `package/bin`; it differs when any file there changes.
The scanning files are the same in every run.

| scanning file | SHA-256 |
|---|---|
| vorwatch-cflow | `fcbb24d6fb200c9d692746d3b89b2ba8b5f036918e7965f3f8f8800e2acb8dc4` |
| vorwatch-coderules | `4cd9b52f25c108a043d8329262d9cae2f0b88cb4a586762bfa74f68dceb6e127` |
| vorwatch-coderules-more | `78a5d4305eaa40d86930283092773fa4e95c7272ea370c0f544661f692adbc86` |
| vorwatch-csflow | `01f6dfab64a504d1d9195a8b533609a5637be8401708a31cc78707ad966d5c6e` |
| vorwatch-flowcore | `65c52efd69a137dcea1f8055409f6332d2f952a9ad9735f179c4ca2bdb0772ab` |
| vorwatch-goflow | `5400bb7414a1d15a556bd255c4bc35e88ce7995341928bb563a29270f7105007` |
| vorwatch-javaflow | `ae4015ba7e1c9ab244339a762aa0f4d2cba7cd0a001a2cd20e9634257ba5917f` |
| vorwatch-jsflow | `2c57223253c8a32fc3b77b58766a9f6211c6f5fa1feba6d23cc1e30d062fe2af` |
| vorwatch-libscan | `af2f5dd90abbc9a5940eedd02024f704241d079951da6286a70add6cb4347c13` |
| vorwatch-phpflow | `2809f41987416cf92e235640ccbd9bfda50d3f2c1ee00bafb9565c0e983673d4` |
| vorwatch-rbflow | `085d06b439ac607a24d0c9da88a9e15382b391e0a33222b8d9dbda42219ffa15` |
| vorwatch-taint | `438b74b044c9c20b8b69cd8411d68546cc2d7766c07c6f05650a7283445b1dfe` |
