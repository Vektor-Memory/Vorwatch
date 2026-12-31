#!/bin/bash
# Owner-run live test of tickets on Jira Data Center, with made-up scan data. Never run by the tests.
# Use a test project. It files one ticket, checks it stays open while the finding is listed or unchecked, then closes it.
#   VORWATCH_JIRA_URL=https://jira.example.com[/context] VORWATCH_JIRA_PROJECT=KEY bash parity/live_jira_datacenter.sh
# VORWATCH_JIRA_TOKEN (a personal access token) is asked for if not set. VORWATCH_JIRA_ISSUE_TYPE defaults to Task.
set -eu
cd "$(dirname "$0")/.."
: "${VORWATCH_JIRA_URL:?set it to the Jira address}" "${VORWATCH_JIRA_PROJECT:?set it to a test project key}"
if [ -z "${VORWATCH_JIRA_TOKEN:-}" ]; then read -r -s -p "Jira personal access token: " VORWATCH_JIRA_TOKEN; echo; fi
unset VORWATCH_JIRA_EMAIL VORWATCH_GITHUB_ISSUES_REPO VORWATCH_GITHUB_ISSUES_TOKEN
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export VORWATCH_JIRA_URL VORWATCH_JIRA_PROJECT VORWATCH_JIRA_TOKEN VORWATCH_DIR="$work" VORWATCH_CONFIG="$work/none"
export VORWATCH_CLOUD_CONF="$work/cloud.conf" VORWATCH_NOTIFY_NAME="livetest-$(date +%s)"
PY="${PYTHON:-python3}"
"$PY" bin/vorwatch-cloud on jira >/dev/null
alert='LIB-VULN-WATCH: npm vorwatch-made-up 1.0.0 has GHSA-test-test-test (CRITICAL), fixed in 2.0.0'
stat=$'STAT\tnpm\t1\t1\n'
find=$'FIND\tnpm\tvorwatch-made-up\t1.0.0\tGHSA-test-test-test\tCRITICAL\t2.0.0\t/made-up\n'
ok=$'OK\tcomplete\n'
expect() { case "$2" in *"$1"*) echo "ok: $3" ;; *) echo "FAIL: $3: $2"; exit 1 ;; esac; }
close() { printf '%s' "$1" | "$PY" bin/vorwatch-ticketclose 2>&1; }

expect "1 new ticket(s)" "$(echo "$alert" | "$PY" bin/vorwatch-notify-more 2>&1)" "ticket filed"
rm "$work/tickets.json"
expect "0 new ticket(s), 1 already filed" "$(echo "$alert" | "$PY" bin/vorwatch-notify-more 2>&1)" "found again by search, not filed twice"
out=$(close "$stat$find$ok"); [ -z "$out" ] || { echo "FAIL: still-vulnerable ticket touched: $out"; exit 1; }; echo "ok: left open while vulnerable"
expect "no ticket touched" "$(close "$stat"$'GAP\tnpm\tunread\n'"$ok")" "left open when something was unchecked"
expect "jira: closed " "$(close "$stat$ok")" "closed once gone (if it says 'commented on', no transition fitted)"
echo "Passed. Check in Jira: one ticket named $VORWATCH_NOTIFY_NAME, one comment, a done state and its resolution."
