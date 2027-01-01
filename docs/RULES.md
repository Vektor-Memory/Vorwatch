# Your own code rules

You can write rules in a JSON file, test them, and run them over your code. To include them in the application scan (`vorwatch app` and the scheduled check), set `VORWATCH_CUSTOM_RULES=/path/to/my-rules.json` in `/etc/vorwatch/vorwatch.conf`. As with built-in results, only `HIGH` ones raise an alert.

```
vorwatch rules test my-rules.json
vorwatch rules run my-rules.json /srv/app
```

`rules test` runs each rule on its own examples. It ends with 0 when all pass, 1 when one fails, 2 when the file cannot be read.
`rules run` prints one `FIND` line per match. Start from [custom-rules-example.json](custom-rules-example.json).

## Starter library

`starter.json` holds 15 rules for Python, JavaScript, Go, PHP, Ruby, Java, C# and C, each with a sample that must be found and one that must not. An install puts it in `/usr/local/share/vorwatch/rules/`; in a copy of this project it is `rules/starter.json`. Nothing uses it until you name it.

```
vorwatch rules test /usr/local/share/vorwatch/rules/starter.json
vorwatch rules run /usr/local/share/vorwatch/rules/starter.json /srv/app
```

Copy it before editing: an upgrade replaces it. Some rules overlap built-in checks, so a line can be listed twice.

## Your own data-flow records

`vorwatch userflow` (sources, sinks and sanitisers) is tested with small samples in JavaScript, Go, Ruby and PHP. It follows values, not every path:

- a list or table is one value: input stored under one key counts for every key
- a value cleaned under an `if` still counts when the `if` tests something else and has no `else`

No result is not proof of safety.

## Tests with marked lines

A rule's `tests` may also hold `annotated`: longer examples where comments mark the lines.

| Comment on a line | Meaning |
|---|---|
| `vorwatch:expect` | the rule must find this line |
| `vorwatch:clean` | it must not (so must every unmarked line) |
| `vorwatch:known-miss` | a gap you know about; counted, and the test fails once it is found so you can update the mark |

`vorwatch rules test` runs them. Data-flow record files take `"tests": [{"lang": "python", "code": "..."}]` with the same
marks; run them with `vorwatch userflow test RECORDS.json`.

## Ignoring one finding

```
x = risky(y)   # vorwatch:ignore reason it is safe here
// vorwatch:ignore[rule-id] reason       <- alone on a line: applies to the next line
```

- Works for code findings of `vorwatch app`, `vorwatch rules run` and `vorwatch userflow`. Other checks disregard it.
- A reason is required. `[rule-id]` limits it to one rule of yours, or one userflow class.
- Secrets are never ignored this way, nor any finding next to a line that holds one.
- Every ignored finding is counted and listed with its reason, so a result is never silently clean.
- Anyone who can edit the code can write the comment. `VORWATCH_IGNORE_COMMENTS=false` disregards them all. The server monitor (`vorwatch check`) and the CI gate (`vorwatch ci`) do so unless you set it to `true`; in a pull or merge request the gate always does.

## Propagators

A `userflow` record with `"role": "propagator"` says a call moves input somewhere: from argument `arg` to `to`, which is
`result` (default), `receiver` (the object before the dot) or another argument number (not for JavaScript).

```
{"lang": "python", "role": "propagator", "call": "box.put", "arg": 0, "to": "receiver"}
```

Calls are matched by the name written, and Go, Ruby and PHP need brackets around the arguments.

## A rule

| Key | Meaning |
|---|---|
| `id` | Name of the rule (letters, digits, `.`, `-`, `_`) |
| `message` | What was found |
| `severity` | `HIGH`, `MEDIUM` (default) or `LOW` |
| `languages` | Any of `py`, `js` (includes TypeScript), `go`, `java`, `php`, `ruby`, `c`, `cs` |
| `pattern` or `patterns` | Code to look for. With `patterns`, any one is enough |
| `not` | Patterns that cancel a match starting at the same place |
| `where` | A regular expression for what a metavariable stood for, as tokens joined by spaces |
| `why`, `fix` | Text shown with the finding |
| `tests` | `match`: code that must be found. `clean`: code that must not |

## Patterns

A pattern is code. Spacing, line breaks inside brackets and comments do not matter.

| Write | It stands for |
|---|---|
| `$NAME` (capitals) | One expression. The same name twice must be the same code |
| `...` | Any code, including nothing, such as other arguments |
| `"..."` | Any string. Other strings must have the same content; the kind of quote does not matter |

- A pattern that starts with a name does not match a method: `eval(...)` is not found in `x.eval(1)`. Write `$X.eval(...)`.
- Outside brackets, `$NAME` and `...` do not run on to another line.
- `$NAME` stops at a comma or semicolon.

## Limits

Matching is by words and symbols, not by meaning. It does not follow values, know types or resolve imports
(`from yaml import load` is not `yaml.load`). JavaScript regular expression literals can confuse it.
A file that costs too much to match is reported as not checked.

## Added syntax

| Key | Meaning |
|---|---|
| `inside` | Match must be within one of these: its block, brackets or indented body |
| `not-inside` | Matches within one of these are dropped |
| `has` | Patterns a metavariable must contain, e.g. `{"$SQL": "request.args"}` |
| `for` | Per language `pattern`, `patterns`, `not`, `inside`, `not-inside`; replaces the general one |

| Write | It stands for |
|---|---|
| `$...NAME` | Any number of arguments; same name twice must be same code |
| a line with only `...` | Other statements in between, within the same block |

Write a header without brace or body (`while (...)`). With `...` lines the finding is on the first line. `not` can use `...` lines too. Order is by text position; `if` branches are not told apart.
