#!/usr/bin/env bash
# make the archive vorwatch-get.sh installs, and print its SHA-256. Nothing is uploaded.
#   bash make-package.sh OUTDIR
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
[ $# -eq 1 ] || { echo "use: make-package.sh OUTDIR" >&2; exit 2; }
mkdir -p "$1"
cd "$1"
version=$(sed -n 's/^ *"version": *"\([^"]*\)".*/\1/p' "$root/package.json")
name="vorwatch-$version.tgz"
tar -C "$root" --exclude=__pycache__ --transform='s,^,package/,' -czf - bin ci-templates checks-examples rules skills vscode SPEC-ATTRIBUTION.txt install.sh package.json README.md LICENSE vorwatch.conf.example vorwatch.logrotate > "$name"
sha256sum "$name" | tee "$name.sha256"
