#!/usr/bin/env bash
# bash test/host-checks.sh   (Linux; uses a throw-away HOME and a fake /etc and /proc)
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d); trap 'kill $P 2>/dev/null; rm -rf "$T"' EXIT
export VORWATCH_CONFIG=/dev/null VORWATCH_EMAIL_TO= VORWATCH_IPBAN_LOG=/dev/null
export HOME="$T/home" VORWATCH_DIR="$T/data" VORWATCH_SYS_ROOT="$T/root" VORWATCH_VULN_SCAN=false VORWATCH_ROOTKIT_SCAN=false
mkdir -p "$T/bin"; printf '#!/bin/sh
[ "$1" = "-n" ] && shift
exec "$@"
' > "$T/bin/sudo"; chmod +x "$T/bin/sudo"; export PATH="$T/bin:$PATH"   # never wait for a password
mkdir -p "$HOME" "$T/root/etc/sudoers.d" "$T/root/etc/apt/apt.conf.d" "$T/root/var/run" "$T/root/proc/sys/kernel" "$T/root/proc/1"
echo 'root:x:0:0::/root:/bin/sh' > "$T/root/etc/passwd"; echo 'root:*:1::::::' > "$T/root/etc/shadow"
echo 'APT::Periodic::Unattended-Upgrade "1";' > "$T/root/etc/apt/apt.conf.d/20auto"
echo 2 > "$T/root/proc/sys/kernel/randomize_va_space"
printf 'MemTotal: 100 kB\nMemAvailable: 90 kB\n' > "$T/root/proc/meminfo"; echo '0 0 0 1/1 1' > "$T/root/proc/loadavg"
fails=0; has() { if grep -qF "$1" "$T/data/"*.log; then echo "ok   $1"; else echo "FAIL $1"; fails=1; fi; }
bash bin/vorwatch check > "$T/out1" 2>&1 || { echo "FAIL first check exit"; fails=1; }
grep -E 'unbound variable|syntax error|command not found' "$T/out1" && fails=1
if grep -qE '(HARDENING|PROCESS|HEALTH)-WATCH' "$T/data/"*.log; then echo "FAIL first run alerted"; fails=1; else echo "ok   first run is quiet"; fi
echo 'evil:x:0:0::/:/bin/sh' >> "$T/root/etc/passwd"; echo 'ghost::1::::::' >> "$T/root/etc/shadow"
echo 0 > "$T/root/proc/sys/kernel/randomize_va_space"; touch "$T/root/var/run/reboot-required"; echo 'x ALL=(ALL) NOPASSWD:ALL' > "$T/root/etc/sudoers.d/x"
ln -s /tmp/miner "$T/root/proc/1/exe"; printf 'MemTotal: 100 kB\nMemAvailable: 2 kB\n' > "$T/root/proc/meminfo"; echo '99 99 999 1/1 1' > "$T/root/proc/loadavg"
bash bin/vorwatch check > "$T/out2" 2>&1 || { echo "FAIL second check exit"; fails=1; }
has "UID 0): evil"; has "empty password: ghost"; has "Address randomisation"; has "reboot is waiting"; has "Sudo rule file"; has "/tmp/miner"; has "Memory is over"; has "Load has stayed"
n=$(cat "$T/data/"*.log | wc -l); bash bin/vorwatch check >/dev/null 2>&1
m=$(grep -cE '(HARDENING|PROCESS|HEALTH)-WATCH' "$T/data/"*.log); bash bin/vorwatch check >/dev/null 2>&1
[ "$m" = "$(grep -cE '(HARDENING|PROCESS|HEALTH)-WATCH' "$T/data/"*.log)" ] && echo "ok   alerts once" || { echo "FAIL repeats"; fails=1; }
# 0.12 easy items: new findings, inventory, allowlist, extra urgent kinds
mkdir -p "$T/root/dev" "$T/root/etc/cron.d"; echo x > "$T/root/dev/.hidden"; echo x > "$T/root/etc/cron.d/loose"; chmod 666 "$T/root/etc/cron.d/loose"
echo 'tmpfs /dev/shm tmpfs rw,relatime 0 0' > "$T/root/proc/mounts"
printf '#!/bin/sh\necho "2: eth0: <BROADCAST,PROMISC,UP> mtu 1500"\n' > "$T/bin/ip"; printf '#!/bin/sh\necho no\n' > "$T/bin/timedatectl"; chmod +x "$T/bin/ip" "$T/bin/timedatectl"
echo 'newbie:x:1001:1001::/h:/bin/sh' >> "$T/root/etc/passwd"
echo "2999-01-01 Clock is not synchronised" > "$T/data/allow.txt"; echo "2000-01-01 listening to all traffic" >> "$T/data/allow.txt"
bash bin/vorwatch check > "$T/out3" 2>&1 || { echo "FAIL third check exit"; fails=1; }
grep -E 'unbound variable|syntax error|command not found|bad substitution' "$T/out3" && fails=1
has "Mount /dev/shm is missing"; has "/etc/cron.d/loose"; has "/dev/.hidden"; has "listening to all traffic: eth0"; has "added account newbie"
if grep -q "ALERT:.*Clock is not" "$T/data/alerts.log"; then echo "FAIL allowlist"; fails=1; elif grep -q "ALLOWED:.*Clock is not" "$T/data/allowed.log"; then echo "ok   allowlist, and an expired line is ignored"; else echo "FAIL allowlist not used"; fails=1; fi

bash bin/vorwatch report > "$T/rep" 2>&1; bash bin/vorwatch report --json > "$T/json" 2>/dev/null
for w in "Hardening changes:" "Host Checks" "UID 0): evil" "/tmp/miner" "Memory is over"; do grep -qF "$w" "$T/rep" && echo "ok   report: $w" || { echo "FAIL report: $w"; fails=1; }; done
python3 -c 'import json,sys; s=json.load(open(sys.argv[1]))["summary"]; sys.exit(0 if s["hardening_alerts"] and s["process_alerts"] and s["health_alerts"] else 1)' "$T/json" && echo "ok   json report counts" || { echo "FAIL json counts"; fails=1; }
echo "exit $fails"; exit $fails
