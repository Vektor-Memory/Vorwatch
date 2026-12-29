# Vorwatch benchmark results

Written by `bench.py`. Method, limits and licences: `METHOD.md`.

**None of the five accuracy benchmarks is independent: Vorwatch's rules were tuned on all of them.** The held-out half shares code templates with the development half.

Score = true positive rate minus false positive rate, averaged over categories, in points.

## Summary

| benchmark | tool | development | held-out | all | all: caught | all: false alarms |
|---|---|--:|--:|--:|--:|--:|
| OWASP BenchmarkPython 0.1 | Vorwatch default | 90.6 | 88.1 | 90.0 | 92.9% | 2.8% |
| OWASP BenchmarkPython 0.1 | Vorwatch with --extra-tier | 97.5 | 94.7 | 96.8 | 100.0% | 3.2% |
| OWASP BenchmarkJava 1.2 | Vorwatch default | 89.4 | 87.5 | 88.7 | 88.7% | 0.0% |
| OWASP BenchmarkJava 1.2 | Vorwatch with --extra-tier | 89.4 | 87.5 | 88.7 | 88.7% | 0.0% |
| NIST Juliet 1.3 Java | Vorwatch default | 79.4 | 79.7 | 79.5 | 79.5% | 0.0% |
| NIST Juliet 1.3 Java | Vorwatch with --extra-tier | 93.7 | 93.9 | 93.8 | 94.0% | 0.2% |
| NIST Juliet 1.3 C/C++ | Vorwatch default | 62.6 | 62.9 | 62.7 | 63.0% | 0.3% |
| NIST Juliet 1.3 C/C++ | Vorwatch with --extra-tier | 80.9 | 80.8 | 80.9 | 82.3% | 1.4% |
| NIST Juliet 1.3 C# | Vorwatch default | 76.4 | 76.4 | 76.4 | 76.4% | 0.0% |
| NIST Juliet 1.3 C# | Vorwatch with --extra-tier | 91.1 | 91.3 | 91.2 | 91.2% | 0.0% |

## Where Vorwatch loses

Categories scoring under 90 on all cases, with `--extra-tier` / default.

- OWASP BenchmarkPython 0.1: cmdi 86 / 86; hash 100 / 0; ldapi 85 / 85
- OWASP BenchmarkJava 1.2: crypto 75 / 75; hash 69 / 69; ldapi 89 / 89; pathtraver 89 / 89; trustbound 87 / 87; xss 89 / 89
- NIST Juliet 1.3 Java: divzero 87 / 0; intoverflow 72 / 0; null 84 / 0; pathtraver 77 / 77
- NIST Juliet 1.3 C/C++: buffer 66 / 66; cleartext 88 / 88; cmdi 79 / 79; divzero 81 / 0; format 88 / 88; intoverflow 77 / 0; ldapi 88 / 88; memfree 59 / 59; null 78 / 0; pathtraver 48 / 48
- NIST Juliet 1.3 C#: cleartext 47 / 47; divzero 89 / 0; intoverflow 81 / 0; null 82 / 0
- Dependencies, kafka: 2 of 11 packages Trivy lists were not read.

## OWASP BenchmarkPython 0.1

Run 2026-12-29. Windows 11, AMD64 Family 25 Model 33 Stepping 2, AuthenticAMD, 12 logical CPUs. Python 3.13.3. Vorwatch 0.17.0, code digest `9dbca44cec85349f`.

1230 cases. Vorwatch scan 7 s. Files or problems skipped: 0.

| category (all cases: caught % / false alarms %) | Vorwatch default | Vorwatch with --extra-tier |
|---|--:|--:|
| cmdi | 100.0 / 14.3 | 100.0 / 14.3 |
| codeinj | 100.0 / 0.0 | 100.0 / 0.0 |
| deserialization | 100.0 / 5.6 | 100.0 / 5.6 |
| hash | 0.0 / 0.0 | 100.0 / 0.0 |
| ldapi | 100.0 / 15.4 | 100.0 / 15.4 |
| pathtraver | 100.0 / 0.0 | 100.0 / 0.0 |
| redirect | 100.0 / 0.0 | 100.0 / 0.0 |
| securecookie | 100.0 / 0.0 | 100.0 / 0.0 |
| sqli | 100.0 / 0.0 | 100.0 / 0.0 |
| trustbound | 100.0 / 0.0 | 100.0 / 0.0 |
| weakrand | 100.0 / 0.0 | 100.0 / 0.0 |
| xpathi | 100.0 / 0.7 | 100.0 / 0.7 |
| xss | 100.0 / 3.4 | 100.0 / 8.6 |
| xxe | 100.0 / 0.0 | 100.0 / 0.0 |

## OWASP BenchmarkJava 1.2

Run 2026-12-27. Windows 11, AMD64 Family 25 Model 33 Stepping 2, AuthenticAMD, 12 logical CPUs. Python 3.13.3. Vorwatch 0.17.0, code digest `a837d16f28cef460`.

2740 cases. Vorwatch scan 12 s. Files or problems skipped: 0.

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

Run 2026-12-29. Windows 11, AMD64 Family 25 Model 33 Stepping 2, AuthenticAMD, 12 logical CPUs. Python 3.13.3. Vorwatch 0.17.0, code digest `9dbca44cec85349f`.

14912 cases. Vorwatch scan 86 s. Files or problems skipped: 0.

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
| null | 0.0 / 0.0 | 83.8 / 0.0 |
| pathtraver | 77.0 / 0.0 | 77.0 / 0.0 |
| redirect | 97.3 / 0.0 | 97.3 / 0.0 |
| securecookie | 100.0 / 0.0 | 100.0 / 0.0 |
| sqli | 97.3 / 0.0 | 97.3 / 0.0 |
| weakrand | 100.0 / 0.0 | 100.0 / 0.0 |
| xpathi | 97.3 / 0.0 | 97.3 / 0.0 |
| xss | 97.3 / 0.0 | 97.3 / 0.0 |

## NIST Juliet 1.3 C/C++

Run 2026-12-25. Windows 11, AMD64 Family 25 Model 33 Stepping 2, AuthenticAMD, 12 logical CPUs. Python 3.13.3. Vorwatch 0.17.0, code digest `0c719d47068dc2fc`.

36321 cases. Vorwatch scan 103 s. Files or problems skipped: 0.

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

Run 2026-12-25. Windows 11, AMD64 Family 25 Model 33 Stepping 2, AuthenticAMD, 12 logical CPUs. Python 3.13.3. Vorwatch 0.17.0, code digest `0c719d47068dc2fc`.

11696 cases. Vorwatch scan 27 s. Files or problems skipped: 0.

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

Run 2026-12-25. Windows 11, AMD64 Family 25 Model 33 Stepping 2, AuthenticAMD, 12 logical CPUs. Python 3.13.3. Vorwatch 0.17.0, code digest `7616f39f43890568`.

Reference list: Trivy 0.77.0. Counts of name and version pairs; this is not advisory accuracy.

| project | read by Vorwatch | in reference list | in both | Vorwatch s |
|---|--:|--:|--:|--:|
| django | 7 | 6 | 6 | 0.2 |
| kafka | 110 | 11 | 9 | 0.3 |
| curl | 12 | 10 | 10 | 0.0 |
| efcore | 258 | 224 | 224 | 0.9 |
| nest | 1471 | 1471 | 1471 | 0.1 |

## Code measured

The code digest covers all of `package/bin`; it differs when any file there changes.
**Scanning files differ between runs: vorwatch-blockflow, vorwatch-cflow, vorwatch-coderules, vorwatch-coderules-more, vorwatch-csflow, vorwatch-flowcore, vorwatch-goflow, vorwatch-javaflow, vorwatch-jsflow, vorwatch-ktflow, vorwatch-libscan, vorwatch-phpflow, vorwatch-rbflow, vorwatch-rsflow, vorwatch-scalaflow, vorwatch-swiftflow, vorwatch-taint, vorwatch-userflow.**

| scanning file | SHA-256 |
|---|---|
| vorwatch-blockflow | `absent / d42e9cd7acba1c8ba5ebfa57b5189c3a3c5bdad78d65054a65ea18e9fa15e7e4` |
| vorwatch-cflow | `8750d6e20ffcff4780eeb49c31e82428f3563aa823523ff1b8d867ed7fd3a3f5 / 8ad4c66160e0165086bec4532d2c8dc1115ce6524a177f260eec06cf1814ec07 / fcbb24d6fb200c9d692746d3b89b2ba8b5f036918e7965f3f8f8800e2acb8dc4` |
| vorwatch-coderules | `21c7aa301b7651bc4e5deaeb73a7d9fd816dc6540f5ce6d9a6222992151ec3e2 / 3c8531c4cb436a5090c0fa363828494b0378442c19691a8e4757ed8fa5fd4d3e / dc5bf74d0ba22f8d1ad043f11cd1f83034f10d4dda74a3156d8316e4fd1dc419 / e25ae11f16b195003eea0150f93f417e63491499553fbd816f004525a940b037` |
| vorwatch-coderules-more | `8135ef1cf69a5a56856c154475c292b0b2e71785cd8c04ca05efc47b0121cf36 / ec8f314b9376a5d7a94632769c523d64ad9e8f95f2b8482b30350365cb97a95a / ecfa76caa79cbe01679aa880cb5dd5207baf3ab691540e93c6cd5fdb861fde7a / ed4faf42d63c0fc6feded94f147a77a865b7336516da5de5d3bd91b941814fc3` |
| vorwatch-csflow | `01f6dfab64a504d1d9195a8b533609a5637be8401708a31cc78707ad966d5c6e / 72adc264ee14151e6cc9889d30263e152dbf602f9afd6ead47812aab850e5496 / e949e904f952d26123d1e1ef403840ecb6ccb44c79e2679d1d580a3ba3819048` |
| vorwatch-flowcore | `436211aa1f545bac29baa9abef628586ab7f63458b31d50fdde4abc6ccb90b06 / 5d70b9e886f99f569e4ac12ea2f2d3f2dedcf50c57ff67b52527740f2610bc8c / 680e82482d051fb4337160741543f3a250e599bee9774da34d2aea1ddbdd838c` |
| vorwatch-goflow | `5a08a30fdf558326e321b3d354c7be6ff8730e65f4e74e1e15e523e043a8fe42 / cd46527bb45d35b3187e4c04f06ef74d0d5bba99dd9884cbb0b096a705f5d035 / e13df46eb43edb8bd18755475c566d08dc2a6dcd63f2cbdfb5c8c0aaee6d984d / f943b02cbb22e2eb94e191c5f356ef2f12c727f6cd08c3706a7db56955b6a3ad` |
| vorwatch-javaflow | `298f2d7334c33174082a45501b289393ad9984a746639b5c0afee04aa90507cd / ae4015ba7e1c9ab244339a762aa0f4d2cba7cd0a001a2cd20e9634257ba5917f / f78139cf4f3078eed75b4f10d9d466f28e5164022a8ec6f24c239abe99714f64` |
| vorwatch-jsflow | `368b4b728a8130804c97c252d76742ad36e023c221ba9df2ac151d639d643807 / 4cfce46adc14f4fe16a0e8bcec3b06b5c99cab73e72c3ba8b861859bf2f0b5f3 / a0472fb2dded5fee36eca98738a2ba000838e4e046948ade17a4547d52425e7c / ddec355f3fca60ed018b7c02490afd34be90671c2de4df9b59003a797d9d9e22` |
| vorwatch-ktflow | `9bd4101789f705dac6dafd8fd711ee268541b02ab5b88a4259bb2a26167612c8 / absent / e5017cd1144d36c632ae15571b147733d4ec4120e5a1a9d8d716fdc8754e589a` |
| vorwatch-libscan | `05e1268000832d20d3f55a81a4ae7cf9a9317a66889645ea864779d0417ef282 / 22e565c9e9e3068895cdea0d45eef8889cf467454671530e75e71ec3ee0a7ff4 / 35f663c09daea3f07916f5eac4c2f73b0cfdfd242cca072af17326d7b7f78e50 / 791a8ed1385abd28b91bcf17ce128ace93bb22b46eb4b8cf2d6a9454cea6c428` |
| vorwatch-phpflow | `5743f400b71d051333be8264f5821ee98b519b514e67d092298e5c5826bdf667 / 7b4cce112ad1b3d82352e705850235575bb7a4b475b4a7f683c8f2a7746ac938 / b1717c9dba8da32e1a058e426e4142bddca979f0b92b3132b827c754a1519eec / eae19100eba8b629934fbad0b2b3312f5abd7e1ae84652d6a11a990e5b63d3ba` |
| vorwatch-rbflow | `2ae7117eef49f926f80bd31350b0b762391cd0012987bb4cf96a114bae42e612 / 3b1710280bec5e1fa445add3e2436742ba837efe666ec50715ec058c4793b01f / 4dedb788c3e8c06167820c1ebb0d47bb587f74a16e390aad9065890be5d15a5b / f2dc68b7ea7c038b4fe265951389b6a1d6dd09e976eaee454ed6a23e81fe1b9f` |
| vorwatch-rsflow | `40006c315a315abb15bab724910490506da72d2f0839b7358da360bd17b30053 / absent` |
| vorwatch-scalaflow | `505fe17de6fbc42682c48833c405efb7799dfbc65d52c0b754ad82a9652da17e / absent` |
| vorwatch-swiftflow | `6d4dae54e9c6897cb58c5aca183ebdbec34690e9995eb45ea31701359682d2a0 / absent` |
| vorwatch-taint | `01d9a9c176c27831957ab76510a23b4dd93621992bb7ae4ce4e2a46419ca28fb / 438b74b044c9c20b8b69cd8411d68546cc2d7766c07c6f05650a7283445b1dfe / 67d8f97709f7607b0abde7fd12016df1bfc625a590ce46a8d938ca8f565df392 / acbc936eda9ebd55920d5027d9ea2d2eaecfc3040476c401b3336965c1c74354` |
| vorwatch-userflow | `5089b536c34ee540cbf46af21afa94c436a28eb671480d089d6c2b2eaf177bb5 / 6ecdd80efa8ea0b59bf32317e3225244da86ca2a6d51937d3f8dd30c61bdebb5 / f24a808dc70e28071ad595e35c0007d1efa79c68fe0948db5ffae7de79d316b2 / f4fb31d7087a5e44653afc0f3afc2906fe647662b68aacb3c897cfcd5be5a22a` |
