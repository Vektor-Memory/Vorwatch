# Security and leak review, 0.17.0 (2026-12-23)

Scope: cloud and advisory calls, SBOM and SARIF imports, image scanning, report, schedule, email and webhook senders, MCP server, confirm, CI, dashboard, engines on hostile source. Attacker controls files, logs, repository content, and may be a local user.

## Fixed

| Severity | Problem | Fix |
|---|---|---|
| High | A named pipe under a lockfile or source name hung the library scan, SBOM, onboard, taint, C/C++ and C# checks (run as root, over folders other users own) | Only plain files are read |
| High | No size limit on lockfiles; a link to `/dev/zero` under a lockfile name could fill memory | Plain files of 64 MB or less |
| High | Package names, versions and paths could add forged lines (`OK`, `FIND`) to scan output, or send terminal control codes | Control characters removed |
| High | One damaged lockfile could end the whole library scan | That file is reported, the rest are scanned |
| High | A hostile image: an RPM database could run for ever or build huge values; a small layer could expand into memory without limit | Plain tables only, time and size limits; every layer is capped |
| Medium | A `pom.xml` or `.props` file in an image could read files of the host or `/tmp` | Reads confined to the unpack folder |
| Medium | CI wrote its reports through links planted in the repository | Links are removed first; a linked default folder is refused |
| Medium | A failed send could print the Telegram token, webhook address or email key to the log | Only the kind of error is printed |
| Medium | Schedules sent the Telegram token to any host in `VORWATCH_TELEGRAM_API_BASE` | Telegram or this machine only, as in `notify` |
| Medium | `install.sh --defaults` left `vorwatch.conf` readable by others | Mode 600; the wizard creates it private too |
| Low | A hostile SARIF file could crash triage and the report | Values checked, 32 MB limit |
| Low | CI template used `upload-sarif@v3` | v4 (checked against the codeql-action README) |

Tests: `tests/test_security.py`. All Python tests and the VS Code test pass in WSL Ubuntu.

## Open

- `vorwatch-javaflow` (being edited elsewhere, not changed): a named pipe called `*.java` hangs it. `read_text` should read plain files only, and its file list should skip the rest. C/C++ uses the same reader, but its file list is now filtered.
- CI: a pull request can edit `vorwatch-decisions.json`, the baseline and the committed helpers in `.vorwatch/bin`, so it can hide its own findings. On same-repository pull requests the helpers also run with any comment token you add. Require review for those paths.
- Dashboard: a local user can lock out sign-in (30 wrong tries in 5 minutes) or hold all 64 connections.
- A user who swaps a file for a link between the check and the read is not covered outside the library parsers.

## Reviewed, no change needed

MCP server (read only, fixed file list, no links, redaction), confirm (loopback, listed sites, HEAD/GET), CI pull request comment, dashboard roles, CSRF, Host check, fleet signatures and CSV export, email and HTML report escaping, cloud switches and redirects.

## Not done

No server, root or real provider test. The dashboard was read, not attacked live, and not rebuilt (no Rust change). Memory use of the code engines on very large hostile source was not measured.
