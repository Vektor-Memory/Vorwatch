#!/bin/bash
# For the owner: one real `vorwatch check` that sends to YOUR test channels, for PARITY row 10.
#   bash parity/real_sends.sh          lists the channels it would use; sends nothing
#   bash parity/real_sends.sh --send   sends for real
# Linux, from a checkout. Credentials come only from the environment; a channel with none set is left out. The settings
# are the ones at the top of bin/vorwatch-notify, -notify-chat, -notify-more and -export, plus
# VORWATCH_EMAIL_TO, VORWATCH_EMAIL_FROM, VORWATCH_RESEND_API_KEY and VORWATCH_WEBHOOK_URL.
# A made-up nginx log raises one urgent alert (address 203.0.113.9). Other urgent findings of this machine go too.
# Jira and GitHub get REAL tickets (up to 5 each): use a test project and a private test repository, and close them.
# /etc/vorwatch/vorwatch.conf is not read and the server's state is not touched: everything is in a new folder.
set -u
[ "${1:-}" = "" ] || [ "$1" = "--send" ] || { echo "use: real_sends.sh [--send]" >&2; exit 2; }
repo=$(cd "$(dirname "$0")/.." && pwd) || exit 1

# channel=variables that must all be set
channels="email=VORWATCH_EMAIL_TO,VORWATCH_EMAIL_FROM,VORWATCH_RESEND_API_KEY
webhook=VORWATCH_WEBHOOK_URL
slack=VORWATCH_SLACK_WEBHOOK_URL
telegram=VORWATCH_TELEGRAM_BOT_TOKEN,VORWATCH_TELEGRAM_CHAT_ID
alert-webhook=VORWATCH_ALERT_WEBHOOK_URL
discord=VORWATCH_DISCORD_WEBHOOK_URL
teams=VORWATCH_TEAMS_WEBHOOK_URL
ntfy=VORWATCH_NTFY_URL
pagerduty=VORWATCH_PAGERDUTY_ROUTING_KEY
gotify=VORWATCH_GOTIFY_URL,VORWATCH_GOTIFY_TOKEN
mattermost=VORWATCH_MATTERMOST_WEBHOOK_URL
matrix=VORWATCH_MATRIX_URL,VORWATCH_MATRIX_TOKEN,VORWATCH_MATRIX_ROOM
zulip=VORWATCH_ZULIP_URL,VORWATCH_ZULIP_EMAIL,VORWATCH_ZULIP_API_KEY,VORWATCH_ZULIP_CHANNEL
healthchecks=VORWATCH_HEALTHCHECKS_URL
uptime-kuma=VORWATCH_UPTIME_KUMA_URL
signed-webhook=VORWATCH_SIGNED_WEBHOOK_URL,VORWATCH_SIGNED_WEBHOOK_SECRET
google-chat=VORWATCH_GOOGLE_CHAT_WEBHOOK_URL
jira=VORWATCH_JIRA_URL,VORWATCH_JIRA_PROJECT,VORWATCH_JIRA_TOKEN
github-issues=VORWATCH_GITHUB_ISSUES_REPO,VORWATCH_GITHUB_ISSUES_TOKEN
syslog=VORWATCH_SYSLOG_ADDR"

on=()
for line in $channels; do
  name=${line%%=*}; vars=${line#*=}; have=1
  for v in ${vars//,/ }; do [ -n "${!v:-}" ] || have=""; done
  if [ -n "$have" ]; then on+=("$name"); echo "will use:  $name"; else echo "left out:  $name (set ${vars//,/ })"; fi
done
[ "${#on[@]}" -gt 0 ] || { echo "no channel is set up" >&2; exit 2; }
[ "${1:-}" = "--send" ] || { echo "nothing sent. Run again with --send"; exit 0; }

# a stand-in address left over from a test must not take the place of the real service
unset VORWATCH_EMAIL_API_URL VORWATCH_TELEGRAM_API_BASE VORWATCH_GITHUB_API_BASE VORWATCH_PAGERDUTY_URL VORWATCH_OFFLINE
work=$(mktemp -d) || exit 1
for name in "${on[@]}"; do
  key=${name^^}; echo "VORWATCH_CLOUD_${key//-/_}=on" >> "$work/cloud.conf"
done
for i in $(seq 200); do
  echo "203.0.113.9 - - [01/Jan/2027:00:00:00 +0000] \"GET /x$i HTTP/1.1\" 404 1 \"-\" \"real-sends\""
done > "$work/access.log"
VORWATCH_DIR="$work" VORWATCH_CLOUD_CONF="$work/cloud.conf" VORWATCH_CONFIG="$work/none.conf" \
  VORWATCH_NGINX_LOG="$work/access.log" bash "$repo/bin/vorwatch" check < /dev/null > "$work/check.out" 2>&1
echo "vorwatch check ended with code $?"
echo "--- delivery log (accepted by the receiver) ---"
cat "$work/deliveries.jsonl" 2>/dev/null || echo "none"
echo "--- failures ---"
grep -H . "$work"/notify-state/* 2>/dev/null | sed "s|$work/notify-state/||" || echo "none"
echo "Now check that each message arrived (syslog answers nothing: look at the receiver)."
echo "code: $(git -C "$repo" log -1 --format=%h 2>/dev/null)   folder, delete when done: $work"
