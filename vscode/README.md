# Vorwatch findings

Shows the findings of [Vorwatch](https://github.com/Vektor-Memory/Vorwatch), a security monitor for Linux servers and code, in the VS Code Problems panel and at the end of the line they are about.

## What it does

- Reads the `.sarif` files Vorwatch writes in your workspace, and updates when they change.
- Can run a scan of the open folder and show the result. No file in the folder is changed.
- Says "incomplete" in the status bar when part of a scan could not be checked.

Findings can be wrong, and a clean result is not proof that the code is safe.

## Use

To show existing results, open a folder that holds a Vorwatch `.sarif` file. Nothing else is needed.

To scan from the editor you need Python 3 and a copy of Vorwatch:

1. In your user settings, set `vorwatch.ciPath` to the full path of `vorwatch-ci`.
2. Open the Command Palette and run **Vorwatch: Scan workspace**.

| Command | What it does |
|---|---|
| Vorwatch: Scan workspace | Runs `vorwatch-ci` on the open folders |
| Vorwatch: Reload findings | Reads the `.sarif` files again |
| Vorwatch: Clear findings | Removes the findings from the editor |

| Setting | Default | What it does |
|---|---|---|
| `vorwatch.sarifGlob` | `**/*.sarif` | Which files to read |
| `vorwatch.inline` | on | Shows each finding at the end of its line |
| `vorwatch.ciPath` | empty | Full path of `vorwatch-ci`, for the scan |
| `vorwatch.pythonPath` | empty | Python 3 to run it with |

## Privacy and safety

- The extension makes no network calls, and starts the scan without the option that looks libraries up online.
- A scan runs only when you ask for it, and only in a trusted workspace.
- Files over 8 MB are not read. At most 50 `.sarif` files are read, and 5,000 findings from each.

## Tried on

VS Code 1.151 on Windows. Not yet tried on Linux, macOS or older versions.

## Licence

Apache-2.0, see `LICENSE`.
