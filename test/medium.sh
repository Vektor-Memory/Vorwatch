#!/usr/bin/env bash
# bash test/medium.sh   (Linux; throw-away data, fake logs and /etc)
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
export VORWATCH_CONFIG=/dev/null VORWATCH_EMAIL_TO= VORWATCH_IPBAN_LOG=/dev/null VORWATCH_RULES="$T/none"
export HOME="$T/home" VORWATCH_DIR="$T/data" VORWATCH_SYS_ROOT="$T/root" VORWATCH_VULN_SCAN=false VORWATCH_ROOTKIT_SCAN=false
export VORWATCH_NGINX_LOG="$T/access.log" VORWATCH_AUTH_LOG="$T/auth.log"
mkdir -p "$T/bin" "$HOME" "$T/root/etc" "$T/data"; printf '#!/bin/sh\n[ "$1" = "-n" ] && shift\nexec "$@"\n' > "$T/bin/sudo"; chmod +x "$T/bin/sudo"; export PATH="$T/bin:$PATH"
fails=0; ok() { if eval "$2" >/dev/null 2>&1; then echo "ok   $1"; else echo "FAIL $1"; fails=1; fi; }

# one planted line per rule, and cases that must stay quiet
for i in $(seq 10 17); do echo "2026-12-07T10:$i:00+0000 host sshd[1]: Failed password for root from 203.0.113.5 port 1 ssh2"; done > "$T/auth.log"
for i in $(seq 10 17); do echo "Dec  7 11:$i:00 host sshd[1]: Invalid user bob from 203.0.113.6 port 1"; done >> "$T/auth.log"
for i in 1 2 3; do echo "2026-12-07T12:0$i:00+0000 host sudo[9]: pam_unix(sudo:auth): authentication failure; user=eve"; done >> "$T/auth.log"
for i in 0 1 2 3 4 5 6 7; do echo "2026-12-07T1$i:00:00+0000 host sshd[1]: Failed password for root from 198.51.100.9 port 1 ssh2"; done >> "$T/auth.log"
for i in $(seq 10 40); do echo "203.0.113.7 - - [07/Dec/2026:10:00:$i +0000] \"GET /x$i HTTP/1.1\" 404 12 \"-\" \"a\""; done > "$T/access.log"
for i in $(seq 10 30); do echo "203.0.113.8 - - [07/Dec/2026:10:00:$i +0000] \"POST /login HTTP/1.1\" 401 12 \"-\" \"a\""; done >> "$T/access.log"
for i in $(seq 10 45); do echo "203.0.113.9 - - [07/Dec/2026:10:00:$i +0000] \"GET /api HTTP/1.1\" 502 12 \"-\" \"a\""; done >> "$T/access.log"
for i in 1 2 3; do echo "203.0.113.20 - - [07/Dec/2026:10:01:0$i +0000] \"GET /p?id=1%20UNION%20SELECT%20pass HTTP/1.1\" 200 1 \"-\" \"a\""; echo "203.0.113.21 - - [07/Dec/2026:10:01:0$i +0000] \"GET /s?q=%3Cscript%3Ealert(1) HTTP/1.1\" 200 1 \"-\" \"a\""; echo "203.0.113.22 - - [07/Dec/2026:10:01:0$i +0000] \"GET /blog/select-a-union-and-sleep?on=load HTTP/1.1\" 200 1 \"-\" \"a\""; done >> "$T/access.log"
inj=$(bash bin/vorwatch-rules)
ok "sql injection rule" "grep -q 'web-sql-injection.*203.0.113.20' <<< \"\$inj\""
ok "script injection rule" "grep -q 'web-script-injection.*203.0.113.21' <<< \"\$inj\""
ok "ordinary words stay quiet" "! grep -q 203.0.113.22 <<< \"\$inj\""
echo "203.0.113.0/24 Test network" > "$T/labels"
out=$(VORWATCH_ADDRESS_LABELS="$T/labels" bash bin/vorwatch-rules)
for p in "ssh-password-guessing.*203.0.113.5" "ssh-user-guessing.*203.0.113.6" "sudo-failures.*eve" "web-scanning.*203.0.113.7" "web-login-guessing.*203.0.113.8" "web-server-errors.*203.0.113.9"; do ok "rule $p" "grep -qP '${p}' <<< \"\$out\""; done
ok "slow attempts stay quiet" "! grep -q 198.51.100.9 <<< \"\$out\""
ok "address label" "grep -q 'Test network' <<< \"\$out\""
ok "simulate" "bash bin/vorwatch-rules --simulate '$T/access.log' nginx | grep -q web-scanning"
ok "explain" "bash bin/vorwatch-rules --explain 203.0.113.5 | grep -q 'Failed password'"

echo 'root:x:0:0::/root:/bin/sh' > "$T/root/etc/passwd"; echo one > "$T/root/etc/app.conf"; echo two > "$T/root/etc/gone.conf"; chmod 644 "$T/root/etc/"*.conf
export VORWATCH_FIM_DIRS=/etc
bash bin/vorwatch check > "$T/o1" 2>&1 || { echo "FAIL check exit"; fails=1; }
echo changed > "$T/root/etc/app.conf"; chmod 600 "$T/root/etc/app.conf"; rm "$T/root/etc/gone.conf"; echo n > "$T/root/etc/new.conf"
bash bin/vorwatch check > "$T/o2" 2>&1
grep -E 'unbound variable|syntax error|command not found|bad substitution' "$T/o1" "$T/o2" && fails=1
L="$T/data/alerts.log"
ok "file mode and contents" "grep -q 'FILE-WATCH: changed mode 644->600 contents' $L"
ok "file added" "grep -q 'FILE-WATCH: added .*new.conf' $L"
ok "file removed" "grep -q 'FILE-WATCH: removed .*gone.conf' $L"
ok "rule alert once" "[ \$(grep -c 'RULE-WATCH: ssh-password-guessing' $L) = 1 ]"
ok "technique tag" "grep -q 'RULE-WATCH:.*\[T1110\]' $L"
ok "nothing hidden on a clean machine" "! grep -q HIDDEN-WATCH $L"
ok "report counts" "bash bin/vorwatch report | grep -q 'Log rule matches:'"
ok "json valid" "bash bin/vorwatch report --json | python3 -c 'import json,sys; json.load(sys.stdin)[\"summary\"][\"file_alerts\"]'"
# a listening port that ss does not show must be reported
mkdir -p "$T/root/proc/net"; printf 'h\n 0: 00000000:FDE8 00000000:0000 0A\n' > "$T/root/proc/net/tcp"
bash bin/vorwatch check >/dev/null 2>&1
ok "hidden port" "grep -q 'HIDDEN-WATCH: port 65000' $L"
# html page and fleet view, with a stand-in for ssh
echo '[2026-12-07 10:00:00 UTC] ALERT: planted <script>x</script>' >> $L
ok "html report" "bash bin/vorwatch html $T/r.html --range all && grep -q '<h2>Alert Summary' $T/r.html"
ok "html is escaped" "grep -q '&lt;script&gt;x' $T/r.html && ! grep -q '<script>' $T/r.html"
printf '#!/bin/sh\ncase "$*" in *good*) bash %s/bin/vorwatch report --range 24h --json ;; *) exit 255 ;; esac\n' "$PWD" > "$T/bin/ssh"; chmod +x "$T/bin/ssh"
printf 'web1 me@good\nweb2 me@down 2222\nbad -oProxyCommand=x\n' > "$T/fleet.conf"
ok "fleet view" "VORWATCH_FLEET=$T/fleet.conf bash bin/vorwatch fleet $T/f.html 2>$T/ferr && grep -q 'web1</td>' $T/f.html && grep -q 'did not answer' $T/f.html"
ok "fleet refuses option-like hosts" "grep -q 'skipped bad line: bad' $T/ferr"
echo "exit $fails"; exit $fails
