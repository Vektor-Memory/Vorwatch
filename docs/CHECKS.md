# Add-on checks and doctor

Add your own checks as data. Nothing in a check file is ever run.

    vorwatch checks add FILE...     validate, run the file's own test, install to /etc/vorwatch/checks.d
    vorwatch checks list|test|run
    vorwatch checks disable ID      (enable ID)
    vorwatch doctor                 what is supported and skipped here; safe to paste into a bug report

`vorwatch check` runs the enabled checks and alerts once per new finding (`ADDON-WATCH:`). To remove a check,
delete its file.

## A check

    {"id": "telnet-listening", "title": "A telnet service is reachable", "type": "port",
     "severity": "high", "port": 23, "fix": "Stop telnet and use SSH",
     "test": {"bad": [["0.0.0.0", 23]], "good": [["127.0.0.1", 23]]}}

| type | keys | test values |
|---|---|---|
| `file_line` | `paths`, `match` (bad if found) or `require` (bad if absent), `ignore_case` | lists of lines |
| `file_permission` | `paths`, `max_mode`, `owner` | `{"mode": "0644", "owner": "root"}` |
| `port` | `port`, `any_address` (default true: loopback is ignored) | `[["address", port]]` |
| `package` | `package`, `state` (`installed` or `absent` is the problem) | lists of package names |

Every check needs `id`, `title`, `severity` (high, medium, low), `fix` and `test`. `distros` (optional) lists
`os-release` ID or ID_LIKE names. The file must be named `<id>.json`. Examples: `checks-examples/`
(installed to `/usr/local/share/vorwatch/checks-examples`; none is active until added).

## Limits

- Check files and their folder must belong to root (or you) and not be writable by others.
- Symbolic links are refused, as are `/proc`, `/sys` and `/dev`. Wildcards only in the file name.
- Check files: 64 KB, 200 checks. Target files: 1 MB. Lines are read to 4096 characters.
- Patterns: 200 characters, no repeat inside a repeated group, stopped after a time limit.
- Findings give the file and line number, never the line's text.
- The dashboard's Checks page lists and switches checks (team admin only). It cannot add them.

## More cloud posture checks

`vorwatch cloud aws|azure|gcp` also runs `vorwatch-cloudrules`: 106 more read-only checks (storage, network, identity, logging, encryption), using the same switches and CLI sign-in. `vorwatch-cloudrules list` shows them and `vorwatch-cloudrules commands` shows every command. Refused or unsupported calls are reported as not checked. Tested against mock answers only, not tried on live accounts.

## Package behaviour

`vorwatch-behave` reads installed JavaScript and Python package files for credential or environment data sent to collector addresses, decoded or obfuscated code that is run, risky install scripts and look-alike names. Package code is read, never run. These are text signs, not proof; hidden variants are missed.

## Cross-file tracing

Cross-file tracing also follows Python star re-exports, src/lib layouts and function aliases, and request values returned by a JavaScript helper. Limits are reported when reached.

A method call is followed into the class the object belongs to, wherever in the project that class is written: Python, JavaScript and TypeScript, Java, C#, Go, PHP, Ruby, Kotlin and C++. The class is read from parameter, field and return type declarations, constructor calls, factory functions, parent classes and, where the language has them, interfaces with few implementations. This is not a compiler: what a list or map holds, a field set to two different classes, and generated code stay unknown, and such a call is not followed. Python and JavaScript/TypeScript read the most shapes. Very large projects reach file limits before every class is known.
