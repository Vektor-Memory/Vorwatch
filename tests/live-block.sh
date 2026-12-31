#!/bin/bash
# Owner-run check of "vorwatch block" on a real, running web server. Use a test server of your own.
#   sudo bash tests/live-block.sh nginx|apache|caddy http://SERVER-ADDRESS[:PORT] /path/to/access.log
# First add the include line(s) from docs/BLOCK.md to the site. Do not use localhost or 127.0.0.1: this machine is never
# blocked, so give the server's own network address. It puts one blocking rule on a made-up path, reloads the server
# twice, and takes the rule out again (also when a step fails). The 24 hour log-only wait is set to 0.
set -u
server="${1:-}"; base="${2:-}"; log="${3:-}"
case "$server" in nginx|apache|caddy) ;; *) echo "use: live-block.sh nginx|apache|caddy URL ACCESS-LOG" >&2; exit 2 ;; esac
case "$base" in ""|*//localhost*|*//127.*|*//\[::1\]*) echo "give the server's network address, not localhost" >&2; exit 2 ;; esac
[ -r "$log" ] || { echo "the access log cannot be read: $log" >&2; exit 2; }
here=$(cd "$(dirname "$0")/.." && pwd)
export VORWATCH_BLOCK=true VORWATCH_BLOCK_WATCH_HOURS=0
block() { python3 -I "$here/bin/vorwatch-block" "$@"; }
code() { curl -gsS -o /dev/null --noproxy '*' --max-time 10 -w '%{http_code}' "$1"; }
bad="$base/vorwatch-live-test/1?q=1%27+or+1=1"
good="$base/vorwatch-live-test/1?q=hello"
id=""
done_() { [ -z "$id" ] || block undo "$id"; }
trap done_ EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

before=$(code "$bad") || fail "the server does not answer at $base"
[ "$before" != 403 ] || fail "the test request is refused already, so nothing could be shown"
out=$(block apply --route '/vorwatch-live-test/{any}' --shape sql --for "$server" --days 1 --yes) || fail "apply: $out"
echo "$out"
id=$(printf '%s\n' "$out" | sed -nE 's/^(b[0-9a-f]{8}): log-only.*/\1/p')
[ -n "$id" ] || fail "no rule was made"
sleep 2
[ "$(code "$bad")" = "$before" ] || fail "log-only changed the answer"
sleep 2
block list --log "$log" | grep -qE "[12] would be blocked" || { block list --log "$log"; fail "log-only did not count the request"; }
# --allow none: the address you are signed in from over SSH is still let through
block enforce "$id" --allow none --log "$log" --yes || fail "enforce"
sleep 2
[ "$(code "$bad")" = 403 ] || fail "the test request was not refused"
[ "$(code "$good")" != 403 ] || fail "an ordinary request was refused"
block undo "$id" || fail "undo"
id=""
sleep 2
[ "$(code "$bad")" = "$before" ] || fail "the request is still answered differently after undo"
echo "PASS: $server log-only, block and undo. Not checked here: the end date (at least one day away)."
