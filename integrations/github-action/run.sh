#!/usr/bin/env bash
# the scan step of action.yml; settings arrive as VW_* variables
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
bin="${VW_BIN:-}"
if [ -z "$bin" ]; then
  for d in "$here/../../bin" "$here/../bin" ".vorwatch/bin"; do
    if [ -f "$d/vorwatch-ci" ]; then bin="$d"; break; fi
  done
fi
if [ -z "$bin" ] || [ ! -f "$bin/vorwatch-ci" ]; then echo "vorwatch-ci was not found; set the vorwatch-bin input" >&2; exit 2; fi
py="${VW_PYTHON:-python3}"
out="${VW_OUT:-vorwatch-reports}"
args=("${VW_PATH:-.}" --out "$out" --fail-on "${VW_FAIL_ON:-HIGH}" --sbom)
if [ "${VW_CHANGED:-false}" = "true" ]; then args+=(--changed); fi
if [ "${VW_ONLINE:-false}" = "true" ]; then args+=(--online-libs); fi
rm -f "$out/vorwatch.sarif"   # never upload an older run's file
rc=0
"$py" "$bin/vorwatch-ci" "${args[@]}" || rc=$?
if [ -f "$out/vorwatch.sarif" ] && [ -n "${GITHUB_OUTPUT:-}" ]; then echo "sarif=$out/vorwatch.sarif" >> "$GITHUB_OUTPUT"; fi
exit "$rc"
