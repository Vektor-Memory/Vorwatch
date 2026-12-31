# Method

## Commands

One command each, from this folder:

```
python -I bench.py owasp-python
python -I bench.py owasp-java
python -I bench.py juliet-java
python -I bench.py juliet-c
python -I bench.py juliet-cs
python -I bench.py deps
```

Each fetches its source into `data/` (or `--data DIR`), checks it, runs, scores, and writes `results/<name>.json` and `RESULTS.md`.
`--src DIR` uses a copy you already have; it is checked the same way. `--vorwatch DIR` picks the code to test (default `../bin`).
`deps` also needs Trivy (fetched by the command, or `--trivy FILE`).

The fetch scripts download third-party material; none of it is stored in this repository.

Needs: Python 3.13, git, and several GB of free space. Internet for the first fetch.

## Sources and checks

| benchmark | pinned by | licence |
|---|---|---|
| OWASP BenchmarkPython 0.1 | commit and git tree (`sources.json`) | GPL-3.0 |
| OWASP BenchmarkJava 1.2 | commit and git tree | GPL-2.0 |
| NIST Juliet 1.3 Java, C/C++, C# | SHA-256 of the zip and of the extracted files | US government work, public domain |
| django, kafka, curl, efcore, nest (`deps`) | commit and git tree | each project's own; only package counts are published |

Benchmark code is read as text. Nothing in it is built, imported or run.

## Tools

- Vorwatch: the files in `bin`, copied before each run; their SHA-256 values are stored with the result. The kit calls the same
  rule, follower and taint functions the app scan uses. It does not call `vorwatch app`, so the app's time budgets do not apply.
- Trivy 0.77.0 (Apache-2.0), checked by SHA-256. Used only for `deps`, as the reference list of packages. No other tool is scored.

## Scoring

- Per category: true positive rate (real weaknesses reported) minus false positive rate (safe cases reported). The overall score is the
  plain average over categories.
- OWASP: the project's `expectedresults` file. A case counts as reported when the tool names that category anywhere in the file.
  This is the OWASP scorecard formula, computed by `bench.py`, not by OWASP's own Java scorer.
- Juliet has no official scorer. Ours: a case is caught when a finding of the matching category lies in a `bad` function, and is a
  false alarm when one lies in a `good` function.
- BenchmarkPython and BenchmarkJava: only the test case folder is scanned.
- `default` is what a user sees. `with --extra-tier` adds the lower-precision results.

## Held-out split

- OWASP: even test number is development, odd is held-out.
- Juliet: SHA-1 of the case id without its flow-variant number `_NN` and extension; even is development, odd is held-out.
  All variants of one template therefore share a half.

The split is fixed by rule, but it is **not a clean hold-out**. Both halves come from the same code patterns, and the rules were built
while these benchmarks were in view. The Juliet rule here was also written after the tuning.

## What our rules were tuned on

**All five accuracy benchmarks.** None of these results is independent evidence of how Vorwatch does on other code.

| benchmark | how it shaped the rules |
|---|---|
| BenchmarkPython | techniques were chosen from its patterns |
| BenchmarkJava | settings and input-following methods were chosen by comparing scores on it |
| Juliet Java, C/C++, C# | same, on a sample of 100 cases per weakness; per-category results on the full sets were read too |

The package-reading gaps found on efcore and kafka were also worked on, so `deps` is not independent either.
Tests on real vulnerabilities show low detection; see the README, which says which of them are still independent.

The exposure ranking benchmark has its own split and notes: `exposure/README.md`.

## Selection

- Juliet: 32 weakness types (`CWES` in `bench.py`), chosen by us. All cases of those types are used. The rest of Juliet is not measured.

## Older Python

Results depend on the Python version: Python 3.10 cannot parse newer syntax that many BenchmarkPython files use.
The figure measured on 3.10 is in `../docs/BENCHMARKS.md`. `results/` holds the 3.13 runs.

## Not checked

- Downloading: the published runs used copies fetched earlier (checked against the pins). The download and unzip steps have not been run.
- Linux: the accuracy figures were measured on Windows only.

## Affected functions from fix commits

```
python -I fixcommits.py DATA_DIR --sample 80 --seed 1
```

How often `vorwatch reach` matches at least one function of the installed release with a fix commit, on a random sample of OSV.dev
advisories (GHSA and PYSEC; withdrawn, malware and those that list functions left out; sampled packages with no release to unpack
replaced). It does not say the functions are the right ones: none were checked by hand. Run of 2027-01-01:

| ecosystem | advisories | name their own commit or pull request | a function found | of those with their own link |
|---|---|---|---|---|
| PyPI | 80 | 61 | 46 (58%) | 45 |
| npm | 80 | 48 | 34 (43%) | 33 |

Most common reasons for none: no function of the installed release matched (PyPI 18, npm 28: among the cases read, the fix was in
another language, changed only release files, or only added code), and no function and no fix commit named (11, 15).
