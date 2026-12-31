# Vorwatch benchmark results

Written by `bench.py`. Method, limits and licences: `METHOD.md`.

**None of the five accuracy benchmarks is independent: Vorwatch's rules were tuned on all of them.** The held-out half shares code patterns with the development half (Juliet keeps the flow variants of one template in one half).

Score = true positive rate minus false positive rate, averaged over categories, in points.

## Summary

| benchmark | tool | development | held-out | all | all: caught | all: false alarms |
|---|---|--:|--:|--:|--:|--:|
| OWASP BenchmarkPython 0.1 | Vorwatch default | 90.6 | 88.1 | 90.0 | 92.9% | 2.8% |
| OWASP BenchmarkPython 0.1 | Vorwatch with --extra-tier | 97.5 | 94.7 | 96.8 | 100.0% | 3.2% |
| OWASP BenchmarkJava 1.2 | Vorwatch default | 89.4 | 87.5 | 88.7 | 88.7% | 0.0% |
| OWASP BenchmarkJava 1.2 | Vorwatch with --extra-tier | 89.4 | 87.5 | 88.7 | 88.7% | 0.0% |
| NIST Juliet 1.3 Java | Vorwatch default | 77.5 | 80.0 | 79.5 | 79.5% | 0.0% |
| NIST Juliet 1.3 Java | Vorwatch with --extra-tier | 92.8 | 94.0 | 93.8 | 94.0% | 0.2% |
| NIST Juliet 1.3 C/C++ | Vorwatch default | 62.8 | 59.6 | 62.7 | 63.0% | 0.3% |
| NIST Juliet 1.3 C/C++ | Vorwatch with --extra-tier | 81.5 | 78.5 | 80.9 | 82.3% | 1.4% |
| NIST Juliet 1.3 C# | Vorwatch default | 73.2 | 74.9 | 76.4 | 76.4% | 0.0% |
| NIST Juliet 1.3 C# | Vorwatch with --extra-tier | 89.9 | 90.7 | 91.2 | 91.2% | 0.0% |

## Where Vorwatch loses

Categories scoring under 90 on all cases, with `--extra-tier` / default.

- OWASP BenchmarkPython 0.1: cmdi 86 / 86; hash 100 / 0; ldapi 85 / 85
- OWASP BenchmarkJava 1.2: crypto 75 / 75; hash 69 / 69; ldapi 89 / 89; pathtraver 89 / 89; trustbound 87 / 87; xss 89 / 89
- NIST Juliet 1.3 Java: divzero 87 / 0; intoverflow 72 / 0; null 84 / 0; pathtraver 77 / 77
- NIST Juliet 1.3 C/C++: buffer 66 / 66; cleartext 88 / 88; cmdi 79 / 79; divzero 81 / 0; format 88 / 88; intoverflow 77 / 0; ldapi 88 / 88; memfree 59 / 59; null 78 / 0; pathtraver 48 / 48
- NIST Juliet 1.3 C#: cleartext 47 / 47; divzero 89 / 0; intoverflow 81 / 0; null 82 / 0
- Dependencies, kafka: 2 of 11 packages Trivy lists were not read.

## OWASP BenchmarkPython 0.1

Run 2026-12-29. Windows 11, AMD64 Family 25 Model 33 Stepping 2, AuthenticAMD, 12 logical CPUs. Python 3.13.3. Vorwatch 0.17.0, code digest `1ac47be25dcac6f4`.

1230 cases. Vorwatch scan 13 s. Files or problems skipped: 0.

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

Run 2026-12-29. Windows 11, AMD64 Family 25 Model 33 Stepping 2, AuthenticAMD, 12 logical CPUs. Python 3.13.3. Vorwatch 0.17.0, code digest `1ac47be25dcac6f4`.

2740 cases. Vorwatch scan 36 s. Files or problems skipped: 0.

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

Run 2026-12-31. Windows 11, AMD64 Family 25 Model 33 Stepping 2, AuthenticAMD, 12 logical CPUs. Python 3.13.3. Vorwatch 0.17.0, code digest `190e4289dc3f1546`.

14912 cases. Vorwatch scan 85 s. Files or problems skipped: 0.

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

Run 2026-12-31. Windows 11, AMD64 Family 25 Model 33 Stepping 2, AuthenticAMD, 12 logical CPUs. Python 3.13.3. Vorwatch 0.17.0, code digest `190e4289dc3f1546`.

36321 cases. Vorwatch scan 87 s. Files or problems skipped: 0.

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

Run 2026-12-31. Windows 11, AMD64 Family 25 Model 33 Stepping 2, AuthenticAMD, 12 logical CPUs. Python 3.13.3. Vorwatch 0.17.0, code digest `190e4289dc3f1546`.

11696 cases. Vorwatch scan 30 s. Files or problems skipped: 0.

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
| vorwatch-blockflow | `66130339342632018c0e740fa0ea92f1215fe33f543657c188eb893ef8d5d379 / absent / d42e9cd7acba1c8ba5ebfa57b5189c3a3c5bdad78d65054a65ea18e9fa15e7e4` |
| vorwatch-cflow | `5728126e6e7e417a3c7dc017dd99e4bce58021aea02d9f2b67e84415c6ed5d29 / 8ad4c66160e0165086bec4532d2c8dc1115ce6524a177f260eec06cf1814ec07 / fcbb24d6fb200c9d692746d3b89b2ba8b5f036918e7965f3f8f8800e2acb8dc4` |
| vorwatch-coderules | `21c7aa301b7651bc4e5deaeb73a7d9fd816dc6540f5ce6d9a6222992151ec3e2 / 3c8531c4cb436a5090c0fa363828494b0378442c19691a8e4757ed8fa5fd4d3e / d2863a0d19fb3514ea4c1a6e234d595fecd2dc40f6e2c1b94052437ce2022a6f` |
| vorwatch-coderules-more | `2df1633f9242f4cd71d8daf07310e23afc0d162144012047341a8f06e37951d3 / ecfa76caa79cbe01679aa880cb5dd5207baf3ab691540e93c6cd5fdb861fde7a / ed4faf42d63c0fc6feded94f147a77a865b7336516da5de5d3bd91b941814fc3` |
| vorwatch-csflow | `01f6dfab64a504d1d9195a8b533609a5637be8401708a31cc78707ad966d5c6e / 6f023e7b5f867cbbbbe1437bfd2dc64777405aafd669043cb7908d377845851d / 72adc264ee14151e6cc9889d30263e152dbf602f9afd6ead47812aab850e5496` |
| vorwatch-flowcore | `5d70b9e886f99f569e4ac12ea2f2d3f2dedcf50c57ff67b52527740f2610bc8c / 680e82482d051fb4337160741543f3a250e599bee9774da34d2aea1ddbdd838c / 8e635c8cb2c2ce8f1271dbb8f5f62998a87545ded6cc30c2b4b28d6ab4192f3c` |
| vorwatch-goflow | `58e73bcc5972fb34e1b18044f407df168991b3b08f119550847ee97288c1c0ee / e13df46eb43edb8bd18755475c566d08dc2a6dcd63f2cbdfb5c8c0aaee6d984d / f943b02cbb22e2eb94e191c5f356ef2f12c727f6cd08c3706a7db56955b6a3ad` |
| vorwatch-javaflow | `298f2d7334c33174082a45501b289393ad9984a746639b5c0afee04aa90507cd / 6b29280b984659915d0ac8970bc92bada8b8e78e87d9f4fd6fdb01e9770ac1b0 / ae4015ba7e1c9ab244339a762aa0f4d2cba7cd0a001a2cd20e9634257ba5917f` |
| vorwatch-jsflow | `3e34a2794f116fb0fcf5260b512e44676953d0538e01af1de2daad63366a438e / 4cfce46adc14f4fe16a0e8bcec3b06b5c99cab73e72c3ba8b861859bf2f0b5f3 / 7a1f360eabbc50c06fb9811f06dd585aea443f9089c805a0b9266bcefae700ee` |
| vorwatch-ktflow | `58fb21ed4b1bdb7a621fe4dcf28d90fc3df13ec6c0f0f904b04142cf7da46922 / 9bd4101789f705dac6dafd8fd711ee268541b02ab5b88a4259bb2a26167612c8 / absent` |
| vorwatch-libscan | `22e565c9e9e3068895cdea0d45eef8889cf467454671530e75e71ec3ee0a7ff4 / 73bc033e7edeb6dd79bc1fa8d219883c718541630bac3b78496cc1ca890ec9a8 / 791a8ed1385abd28b91bcf17ce128ace93bb22b46eb4b8cf2d6a9454cea6c428` |
| vorwatch-phpflow | `5ce0805ce50d4cf29e1c2f1b9e211693cfff131af77bc87f18a1f422f875dfc5 / b1717c9dba8da32e1a058e426e4142bddca979f0b92b3132b827c754a1519eec / eae19100eba8b629934fbad0b2b3312f5abd7e1ae84652d6a11a990e5b63d3ba` |
| vorwatch-rbflow | `4dedb788c3e8c06167820c1ebb0d47bb587f74a16e390aad9065890be5d15a5b / 575465a6d0ac35a1910b38716c64e76b442744221833b86c809d9a6d849b12e8 / efcb8241b526f1f53b82993ad489d960044b265a4df6bc77be5e880d9eade991` |
| vorwatch-rsflow | `40006c315a315abb15bab724910490506da72d2f0839b7358da360bd17b30053 / absent / cd81ae80b635482d4bf3d7c1dce6dd886ef57b8b67ac71701aaf5c40651e22d0` |
| vorwatch-scalaflow | `23d717659716e8586ece23f942f54fc59df46a93610e6081eaf08a2c47e11b68 / 505fe17de6fbc42682c48833c405efb7799dfbc65d52c0b754ad82a9652da17e / absent` |
| vorwatch-swiftflow | `6d4dae54e9c6897cb58c5aca183ebdbec34690e9995eb45ea31701359682d2a0 / absent / ecfd205b13fd5eed053eb00c413556a623afbd914890fdf3802a5c81d74f8a0f` |
| vorwatch-taint | `01d9a9c176c27831957ab76510a23b4dd93621992bb7ae4ce4e2a46419ca28fb / 67d8f97709f7607b0abde7fd12016df1bfc625a590ce46a8d938ca8f565df392 / b737978f8569ab1f5a7db5f7b53cead9871729bb7f1fd663b3a57cf149f64ed1` |
| vorwatch-userflow | `6ecdd80efa8ea0b59bf32317e3225244da86ca2a6d51937d3f8dd30c61bdebb5 / c9fa7b40d5c332306541a6bd391dbbecc292aa80ec3ba443723376abc1dcdbeb / f4fb31d7087a5e44653afc0f3afc2906fe647662b68aacb3c897cfcd5be5a22a` |
