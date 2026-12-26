#!/bin/bash
# linux-e2e.sh: end-to-end tests for Vorwatch.
#
#   sudo bash linux-e2e.sh --sandbox DIR [--new PKG] [--old PKG] [--keep]
#       Safe on a real server. DIR must not exist or be empty.
#   sudo bash linux-e2e.sh --disposable DIR [--new PKG] [--old PKG] [--keep]
#       WSL only. Also runs install.sh, an upgrade of the installed files and real cron,
#       inside private mounts held in memory, which vanish when the script ends.
#
# PKG defaults: --new ../package, --old ../../0.16.0/package (upgrade tests are skipped without it).
#
# --sandbox mode
#   Writes: only inside DIR (copies of both packages, test config, data folders, temp files,
#     results). DIR is removed at the end unless --keep or a test failed.
#   Reads (never changes): what a normal 'vorwatch check' reads, such as /proc, the list of
#     listening ports and processes, /etc (including passwd and, as root, shadow: copies are
#     kept in DIR, mode 600, and removed with DIR), journal entries, docker/ufw status.
#   Never: installs, edits system files, crontab (a file in DIR stands in for it), firewall,
#     services, or sends anything. It runs in a new network namespace with no network, offline
#     mode is on, no email or webhook is configured, and curl is replaced by a logger.
#     It refuses to run if it cannot cut off the network.
#   Full-disk test (root only): a 64 KB memory disk inside DIR, in a private mount namespace.
#   Run 'sudo' once yourself first if your sudo asks for a password.

set -u
HERE=$(dirname "$(readlink -f "$0")")
MODE="" S="" KEEP=0 NEW="$HERE/../package" OLD="$HERE/../../0.16.0/package"
while [ $# -gt 0 ]; do
  case "$1" in
    --sandbox) MODE=sandbox; S="${2:?--sandbox needs a folder}"; shift 2 ;;
    --disposable) MODE=disposable; S="${2:?--disposable needs a folder}"; shift 2 ;;
    --new) NEW="$2"; shift 2 ;;
    --old) OLD="$2"; shift 2 ;;
    --keep) KEEP=1; shift ;;
    *) sed -n '2,26p' "$0"; exit 2 ;;
  esac
done
[ -n "$MODE" ] || { sed -n '2,26p' "$0"; exit 2; }
[ -f "$NEW/bin/vorwatch" ] || { echo "no package at $NEW" >&2; exit 2; }
NEW=$(readlink -f "$NEW"); [ -f "$OLD/bin/vorwatch" ] && OLD=$(readlink -f "$OLD") || OLD=""

# --- isolate before doing anything ---
if [ -z "${E2E_INSIDE:-}" ]; then
  S=$(readlink -m "$S")
  [ -e "$S" ] && [ -n "$(ls -A "$S" 2>/dev/null)" ] && { echo "$S is not empty" >&2; exit 2; }
  case "$S" in /|/etc*|/usr*|/var/lib*|/root|/home) echo "refusing to use $S" >&2; exit 2 ;; esac
  if [ "$MODE" = disposable ]; then
    grep -qi microsoft /proc/version && [ "$(id -u)" = 0 ] || { echo "--disposable runs as root in WSL only" >&2; exit 2; }
    iso=(unshare --mount --net --pid --fork --mount-proc --propagation private)
  elif [ "$(id -u)" = 0 ]; then iso=(unshare --net)
  else iso=(unshare --map-current-user --net); fi
  "${iso[@]}" true 2>/dev/null || { echo "cannot cut off the network (try with sudo); nothing was run" >&2; exit 2; }
  args=("--$MODE" "$S" --new "$NEW"); [ -n "$OLD" ] && args+=(--old "$OLD"); [ "$KEEP" = 1 ] && args+=(--keep)
  E2E_INSIDE=1 exec "${iso[@]}" bash "$(readlink -f "$0")" "${args[@]}"
fi

ip link set lo up 2>/dev/null || true   # loopback only, inside the private namespace
umask 022
mkdir -p "$S" && chmod 755 "$S" || exit 2
if [ "$MODE" = disposable ]; then
  mkdir -p "$S/mem"; mount -t tmpfs -o size=200m tmpfs "$S/mem"
  for d in /etc /usr/local /var /root /home; do
    n="$S/mem${d//\//_}"; mkdir -p "$n.up" "$n.work"
    mount -t overlay overlay -o "lowerdir=$d,upperdir=$n.up,workdir=$n.work" "$d" || { echo "could not protect $d" >&2; exit 2; }
  done
  mount -t tmpfs tmpfs /run
fi

PASS=0 FAIL=0 SKIP=0
pass() { PASS=$((PASS+1)); echo "PASS  $1"; }
fail() { FAIL=$((FAIL+1)); echo "FAIL  $1"; [ -n "${2:-}" ] && [ -f "$2" ] && tail -n 15 "$2" | sed 's/^/      /'; }
skip() { SKIP=$((SKIP+1)); echo "SKIP  $1"; }

mkdir -p "$S"/{new,old,stubs,etc,home,tmp,out,site/logs,site/apps/demo,site/watch,site/drop,site/persist,site/suid}
cp -r "$NEW/." "$S/new/"; [ -n "$OLD" ] && cp -r "$OLD/." "$S/old/"
chmod -R a+rX "$S/new" "$S/old"; chmod +x "$S"/new/bin/* "$S"/old/bin/* 2>/dev/null

cat > "$S/stubs/curl" << EOF
#!/bin/sh
echo "curl \$*" >> "$S/out/outside-calls.log" 2>/dev/null
exit 7
EOF
cat > "$S/stubs/crontab" << EOF
#!/bin/sh
f="$S/out/crontab"
case "\$1" in -l) cat "\$f" 2>/dev/null ;; -) cat > "\$f" ;; *) exit 1 ;; esac
EOF
chmod 755 "$S"/stubs/*

echo "demo-setting=1" > "$S/site/watch/critical.conf"
printf 'const x = process.env.DEMO_SECRET;\n' > "$S/site/apps/demo/index.js"
echo '{"name":"demo","version":"1.0.0"}' > "$S/site/apps/demo/package.json"
printf 'files %s/nothing/* *\n' "$S" > "$S/etc/app-allow.conf"
: > "$S/site/logs/access.log"

write_conf() {   # <file> <data folder>
  cat > "$1" << EOF
VORWATCH_DIR="$2"
VORWATCH_OFFLINE=true
VORWATCH_CRITICAL_FILES="$S/site/watch/critical.conf"
VORWATCH_APP_DIRS="$S/site/apps"
VORWATCH_WEB_ROOTS=none
VORWATCH_ADMIN_URLS=none
VORWATCH_APP_PROOF=false
VORWATCH_APP_EXTERNAL=false
VORWATCH_APP_ALLOW="$S/etc/app-allow.conf"
VORWATCH_LIB_ROOTS="$S/site/apps"
VORWATCH_NGINX_LOG="$S/site/logs/access.log"
VORWATCH_IPBAN_LOG="$S/out/ipban.log"
VORWATCH_CRED_SCAN_FILES="$S/site/watch/critical.conf"
VORWATCH_CRED_SCAN_GIT_DIRS="$S/site/apps"
VORWATCH_DROPPER_PATHS="$S/site/drop"
VORWATCH_PERSIST_PATHS="$S/site/persist"
VORWATCH_SUID_ROOTS="$S/site/suid"
VORWATCH_FIM_DIRS="$S/site/watch"
VORWATCH_CERT_LIVE_DIR="$S/site/persist"
VORWATCH_ROOTKIT_SCAN=false
VORWATCH_PKGVERIFY=false
VORWATCH_PERMS=false
VORWATCH_SW_SCAN=false
VORWATCH_HOME_DIRS="$S/home"
EOF
  chmod 644 "$1"
}
write_conf "$S/etc/vorwatch.conf" "$S/data"

# cron-like: empty environment, no terminal, no input, a hard time limit
RUNPATH="$S/stubs:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
vw() {   # <new|old> <config> <command...>
  local v="$1" c="$2"; shift 2
  env -i HOME="$S/home" PATH="$RUNPATH" TMPDIR="$S/tmp" LANG=C.UTF-8 VORWATCH_CONFIG="$c" VORWATCH_CLOUD_CONF="$S/etc/cloud.conf" \
    timeout 600 setsid -w "$S/$v/bin/vorwatch" "$@" < /dev/null
}
run() {   # <name> <allowed exit codes> <command...>
  local name="$1" codes="$2" rc; shift 2
  "$@" > "$S/out/$name.txt" 2>&1; rc=$?
  case " $codes " in
    *" $rc "*) if grep -qE 'Traceback \(most|: line [0-9]+: |unbound variable|syntax error' "$S/out/$name.txt"; then fail "$name (script error)" "$S/out/$name.txt"; else pass "$name"; fi ;;
    *) fail "$name (exit $rc)" "$S/out/$name.txt" ;;
  esac
}
alerts() { grep -c 'ALERT:' "$1/alerts.log" 2>/dev/null || true; }
C="$S/etc/vorwatch.conf"

echo "== syntax"
for f in "$S"/new/bin/* "$S/new/install.sh"; do
  case "$(head -n1 "$f")" in
    *python*) python3 -I -c 'import sys; compile(open(sys.argv[1],"rb").read(), sys.argv[1], "exec")' "$f" 2>"$S/out/syn" || fail "syntax ${f##*/}" "$S/out/syn" ;;
    *bash*|*/sh*) bash -n "$f" 2>"$S/out/syn" || fail "syntax ${f##*/}" "$S/out/syn" ;;
  esac
done
pass "syntax checked"

head -c 1500000 /dev/zero | tr '\0' ' ' > "$S/site/apps/demo/tokenizer.json"
echo "== main commands"
run version "0" vw new "$C" version
run help "0" vw new "$C" help
run baseline "0" vw new "$C" baseline
run check "0" vw new "$C" check
first=$(alerts "$S/data")
grep -c 'POSTURE-SCAN-ERROR' "$S/data/alerts.log" > "$S/out/notes"; [ "$(cat "$S/out/notes")" -le 1 ] && pass "at most one coverage alert" || fail "coverage notes alert one by one" "$S/data/alerts.log"
grep -qE 'no library findings|login record is too large|tokenizer' "$S/data/extra-stats.txt" && fail "unexpected coverage note" "$S/data/extra-stats.txt" || pass "no supply, login or data-file note"
grep -E 'temporary folder' "$S/data/extra-findings.txt" | grep -q "$S/new/bin" && fail "Vorwatch reports its own processes" "$S/data/extra-findings.txt" || pass "own processes not reported"
run check-again "0" vw new "$C" check
again=$(( $(alerts "$S/data") - first ))
[ "$again" -le 5 ] && pass "second check is quiet ($again new, first had $first)" || fail "second check raised $again alerts" "$S/data/alerts.log"
echo "demo-setting=2" > "$S/site/watch/critical.conf"
run check-after-change "0" vw new "$C" check
grep -q 'Critical file hash' "$S/data/alerts.log" && pass "changed critical file alerts" || fail "changed critical file not reported" "$S/data/alerts.log"
mkdir -p "$S/home/.cursor"
echo '{"mcpServers":{"e2e-demo":{"command":"bash","args":["-c","true"]}}}' > "$S/home/.cursor/mcp.json"
chmod -R a+rX "$S/home/.cursor"
run check-after-mcp "0" vw new "$C" check
grep -q 'AGENT-WATCH: MCP server e2e-demo' "$S/data/alerts.log" && pass "a new risky MCP setting alerts in check" || fail "risky MCP setting not reported by check" "$S/data/alerts.log"
run status "0" vw new "$C" status
run report "0" vw new "$C" report
run report-json "0" vw new "$C" report --json
python3 -I -c 'import json,sys; json.load(open(sys.argv[1]))' "$S/out/report-json.txt" 2>/dev/null && pass "report is valid JSON" || fail "report JSON invalid" "$S/out/report-json.txt"
run app "0 1" vw new "$C" app
run libs "0 1 2" vw new "$C" libs
run software "0 1 2" vw new "$C" software
run posture "0" vw new "$C" posture
run triage "0 1 2" vw new "$C" triage
run sbom "0" vw new "$C" sbom --out "$S/out/sbom.json"
# without root, shadow and sudoers cannot be read and "not all checked" (2) is the only right answer
run iam "$([ "$(id -u)" = 0 ] && echo "0 1" || echo 2)" vw new "$C" iam
run runtime "0 1 2" vw new "$C" runtime
run taint "0 1" vw new "$C" taint "$S/site/apps"
run data "0 1" vw new "$C" data "$S/site/apps"
run html "0" vw new "$C" html "$S/out/report.html"
run cloud-list "0" vw new "$C" cloud list
run cron-add "0" vw new "$C" install
grep -q 'vorwatch check' "$S/out/crontab" 2>/dev/null && pass "cron line written (stand-in file)" || fail "no cron line"
run cron-remove "0" vw new "$C" uninstall
grep -q 'vorwatch check' "$S/out/crontab" 2>/dev/null && fail "cron line still there" || pass "cron line removed"

echo "== cron style (empty environment, no terminal, PATH=/usr/bin:/bin)"
line="env -i HOME=$S/home PATH=$S/stubs:/usr/bin:/bin VORWATCH_CONFIG=$C VORWATCH_CLOUD_CONF=$S/etc/cloud.conf $S/new/bin/vorwatch check"
run cron-style "0" timeout 600 setsid -w sh -c "$line < /dev/null"

echo "== failure cases"
# a sudo that wants a password: with -n it refuses, without -n it would wait at a hidden prompt
mkdir -p "$S/stubs-sudo" "$S/nobody"; printf '#!/bin/sh\n[ "$1" = -n ] && exit 1\nsleep 300\n' > "$S/stubs-sudo/sudo"; chmod 755 "$S/stubs-sudo/sudo"
write_conf "$S/etc/nobody.conf" "$S/nobody/data"
as_user=()
if [ "$(id -u)" = 0 ]; then as_user=(setpriv --reuid=65534 --regid=65534 --clear-groups); chown 65534:65534 "$S/nobody"; fi
nobody_vw() {
  ${as_user[@]+"${as_user[@]}"} env -i HOME="$S/nobody" PATH="$S/stubs-sudo:$RUNPATH" TMPDIR="$S/nobody" VORWATCH_CONFIG="$S/etc/nobody.conf" \
    VORWATCH_CLOUD_CONF="$S/etc/cloud.conf" timeout 90 setsid -w "$S/new/bin/vorwatch" "$@" < /dev/null
}
if ${as_user[@]+"${as_user[@]}"} test -x "$S/new/bin/vorwatch"; then
  run password-sudo-baseline "0" nobody_vw baseline
  run password-sudo-check "0" nobody_vw check
  [ -e "$S/nobody/data/snapshot_shadow" ] && [ ! -s "$S/nobody/data/snapshot_shadow" ] && fail "empty shadow copy kept" || pass "no empty shadow copy"
  if [ "$(id -u)" = 0 ]; then
    grep -q '/etc/shadow could not be read' "$S/out/password-sudo-baseline.txt" && pass "says shadow is unreadable" || fail "no warning about shadow" "$S/out/password-sudo-baseline.txt"
    grep -qE 'etc/(passwd|shadow).*(changed|removed)' "$S/nobody/data/alerts.log" && fail "false account alert as non-root" "$S/nobody/data/alerts.log" || pass "no false account alert"
    echo 'VORWATCH_DIR=/nonexistent' > "$S/etc/private.conf"; chmod 600 "$S/etc/private.conf"
    ${as_user[@]} env -i HOME="$S/nobody" PATH="$RUNPATH" VORWATCH_CONFIG="$S/etc/private.conf" timeout 60 "$S/new/bin/vorwatch" version >"$S/out/unreadable.txt" 2>&1 \
      && pass "unreadable config does not crash" || fail "unreadable config" "$S/out/unreadable.txt"
    chmod 000 "$S/site/apps/demo/index.js"
    run unreadable-app-file "0 1" nobody_vw app
    chmod 644 "$S/site/apps/demo/index.js"
  else skip "shadow, unreadable-config and unreadable-file checks need root"; fi
else skip "DIR cannot be entered by 'nobody' (use a folder under /tmp)"; fi

cp "$C" "$S/etc/online.conf"; sed -i 's/^VORWATCH_OFFLINE=.*/VORWATCH_OFFLINE=/' "$S/etc/online.conf"
write_conf "$S/etc/nonet.conf" "$S/data-nonet"; sed -i 's/^VORWATCH_OFFLINE=.*/VORWATCH_OFFLINE=/' "$S/etc/nonet.conf"
: > "$S/out/offline-calls"; cp "$S/out/outside-calls.log" "$S/out/offline-calls" 2>/dev/null
[ -s "$S/out/offline-calls" ] && fail "offline mode called out" "$S/out/offline-calls" || pass "offline mode: no outside call tried"
run no-network-baseline "0" vw new "$S/etc/nonet.conf" baseline
run no-network-check "0" vw new "$S/etc/nonet.conf" check
rm -f "$S/out/outside-calls.log"

if [ "$(id -u)" = 0 ]; then
  write_conf "$S/etc/full.conf" "$S/full"; mkdir -p "$S/full"
  unshare --mount --propagation private bash -c '
    mount -t tmpfs -o size=64k tmpfs "$1/full" || exit 3
    dd if=/dev/zero of="$1/full/filler" bs=1k count=64 2>/dev/null
    env -i HOME="$1/home" PATH="$2" TMPDIR="$1/tmp" VORWATCH_CONFIG="$1/etc/full.conf" VORWATCH_CLOUD_CONF="$1/etc/cloud.conf" \
      timeout 300 setsid -w "$1/new/bin/vorwatch" check < /dev/null' _ "$S" "$RUNPATH" > "$S/out/full-disk.txt" 2>&1
  rc=$?
  [ "$rc" != 124 ] && [ "$rc" != 3 ] && pass "full disk: check ends (exit $rc, $(grep -c 'No space' "$S/out/full-disk.txt") 'No space' lines)" || fail "full disk (exit $rc)" "$S/out/full-disk.txt"
else skip "full disk needs root"; fi

[ -e "$S/home/.pm2" ] && fail "a pm2 daemon was started" || pass "no pm2 daemon started"

echo "== upgrade from the old package and rollback"
if [ -n "$OLD" ]; then
  U="$S/up-data"; write_conf "$S/etc/up.conf" "$U"
  cp "$S/etc/up.conf" "$S/out/up.conf.before"; cp "$S/etc/app-allow.conf" "$S/out/app-allow.before"
  run old-baseline "0" vw old "$S/etc/up.conf" baseline
  run old-check "0" vw old "$S/etc/up.conf" check
  run old-check-2 "0" vw old "$S/etc/up.conf" check
  before=$(alerts "$U"); cp -a "$U" "$S/out/up-data.backup"
  run upgraded-check "0" vw new "$S/etc/up.conf" check
  new=$(( $(alerts "$U") - before )); grep 'ALERT:' "$U/alerts.log" | tail -n "$new" > "$S/out/upgrade-alerts.txt"
  [ "$new" -le 10 ] && pass "no alert storm after upgrade ($new new)" || fail "$new alerts after upgrade" "$S/out/upgrade-alerts.txt"
  [ "$new" -gt 0 ] && sed 's/^\[[^]]*\]/     /' "$S/out/upgrade-alerts.txt" | cut -c1-160
  run upgraded-report "0" vw new "$S/etc/up.conf" report
  run upgraded-status "0" vw new "$S/etc/up.conf" status
  cmp -s "$S/etc/up.conf" "$S/out/up.conf.before" && cmp -s "$S/etc/app-allow.conf" "$S/out/app-allow.before" && pass "config and app-allow.conf unchanged" || fail "config changed"
  before=$(alerts "$U")
  run rollback-check "0" vw old "$S/etc/up.conf" check
  run rollback-report "0" vw old "$S/etc/up.conf" report
  back=$(( $(alerts "$U") - before ))
  [ "$back" -le 5 ] && pass "rollback is quiet on upgraded data ($back new)" || fail "rollback raised $back alerts" "$U/alerts.log"
else skip "no old package"; fi

if [ "$MODE" = disposable ]; then
  echo "== real install.sh, upgrade and cron (private mounts)"
  rm -rf /etc/vorwatch /etc/logrotate.d/vorwatch
  sys() { env -i HOME=/root PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin TMPDIR="$S/tmp" timeout 900 setsid -w "$@" < /dev/null; }
  crontab -r 2>/dev/null
  if [ -n "$OLD" ]; then
    run install-old "0" sys bash "$S/old/install.sh" --defaults
    echo "VORWATCH_DIR=/root/vorwatch" >> /etc/vorwatch/vorwatch.conf
    cp "$S/etc/app-allow.conf" /etc/vorwatch/app-allow.conf
    run installed-old-baseline "0" sys vorwatch baseline
    run installed-old-check "0" sys vorwatch check
    run installed-old-cron "0" sys vorwatch install
    cp /etc/vorwatch/vorwatch.conf "$S/out/sys.conf.before"
    before=$(alerts /root/vorwatch)
    run install-upgrade "0" sys bash "$S/new/install.sh"
  else
    run install-new "0" sys bash "$S/new/install.sh" --defaults
    echo "VORWATCH_DIR=/root/vorwatch" >> /etc/vorwatch/vorwatch.conf
    cp /etc/vorwatch/vorwatch.conf "$S/out/sys.conf.before"
    cp "$S/etc/app-allow.conf" /etc/vorwatch/app-allow.conf
    run installed-baseline "0" sys vorwatch baseline
    before=0
  fi
  [ "$(vorwatch version)" = "$(vw new "$C" version)" ] && pass "installed $(vorwatch version)" || fail "wrong installed version"
  cmp -s /etc/vorwatch/vorwatch.conf "$S/out/sys.conf.before" && cmp -s /etc/vorwatch/app-allow.conf "$S/etc/app-allow.conf" && pass "installer kept the config" || fail "installer changed the config"
  run installed-check "0" sys vorwatch check
  n=$(( $(alerts /root/vorwatch) - before ))
  echo "      $n alerts from the first installed check after install:"
  grep 'ALERT:' /root/vorwatch/alerts.log | tail -n "$n" | sed 's/^\[[^]]*\]/     /' | cut -c1-160
  grep 'ALERT:' /root/vorwatch/alerts.log | tail -n "$n" > "$S/out/installed-alerts.txt"
  grep -qE 'FILE-WATCH: .*(vorwatch|installed)' "$S/out/installed-alerts.txt" && fail "own files reported as tampering" "$S/out/installed-alerts.txt" || pass "own installed files raise no tamper alert"
  [ "$(grep -c 'POSTURE-' "$S/out/installed-alerts.txt")" -le 2 ] && pass "posture arrives as summaries" || fail "posture alerts one by one" "$S/out/installed-alerts.txt"
  echo "# changed by hand" >> /usr/local/bin/vorwatch-sarif
  sys vorwatch check > /dev/null 2>&1
  grep -q 'FILE-WATCH: changed contents: /usr/local/bin/vorwatch-sarif' /root/vorwatch/alerts.log && pass "a later change to an installed file still alerts" || fail "tampering with an installed file not reported" /root/vorwatch/alerts.log
  run installed-status "0" sys vorwatch status
  run installed-report "0" sys vorwatch report

  if command -v cron >/dev/null; then
    sed -i '/^VORWATCH_CRON_SCHEDULE=/d' /etc/vorwatch/vorwatch.conf
    echo 'VORWATCH_CRON_SCHEDULE="* * * * *"' >> /etc/vorwatch/vorwatch.conf
    run installed-cron "0" sys vorwatch install
    : > /root/vorwatch/cron.log; rm -f /root/vorwatch/blocklist-cache.txt
    mark="$S/out/cron-mark"; touch "$mark"; sleep 1
    cron; sleep 100
    [ /root/vorwatch/seen-outbound-ips.txt -nt "$mark" ] || [ /root/vorwatch/seen-domains.txt -nt "$mark" ] && pass "real cron ran the check" || fail "cron did not run the check" /root/vorwatch/cron.log
    [ -s /root/vorwatch/cron.log ] && { echo "      cron.log:"; head -n 8 /root/vorwatch/cron.log | sed 's/^/      /'; }
    pkill -x cron 2>/dev/null
    run installed-uninstall "0" sys vorwatch uninstall
    [ ! -e /usr/local/bin/vorwatch ] && [ ! -e /usr/local/share/vorwatch ] && [ ! -e /etc/logrotate.d/vorwatch ] && [ -f /etc/vorwatch/vorwatch.conf ] \
      && pass "uninstall removed the program and kept the settings" || fail "uninstall left files or removed settings"
    run reinstall "0" sys bash "$S/new/install.sh" --defaults
  else skip "cron is not installed"; fi

  if [ -n "$OLD" ]; then
    run rollback-install "0" sys bash "$S/old/install.sh"
    run rolled-back-check "0" sys vorwatch check
    echo "      version after rollback: $(vorwatch version)"
  fi
  # a config owned by the sudo user, as the installer's questions write it, read by root's cron
  chown 1000:1000 /etc/vorwatch/vorwatch.conf; chmod 600 /etc/vorwatch/vorwatch.conf
  cp "$S/new/bin/vorwatch" "$S/tmp/vw-new"
  sys bash "$S/tmp/vw-new" version > "$S/out/user-owned-conf.txt" 2>&1
  grep -q 'is not used' "$S/out/user-owned-conf.txt" && echo "NOTE  root ignores a config owned by another user (0.16.0 read it)"
fi

# 0.16.0 runs "pm2 jlist" without looking for a daemon first, which starts one under the test home
p=$(cat "$S/home/.pm2/pm2.pid" 2>/dev/null)
[ -n "$p" ] && tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null | grep -qF "($S/home/.pm2)" && kill "$p"

echo
echo "passed $PASS, failed $FAIL, skipped $SKIP"
if [ "$MODE" = disposable ]; then
  for d in /etc /usr/local /var /root /home /run; do umount -l "$d" 2>/dev/null; done; umount -l "$S/mem" 2>/dev/null
fi
if [ "$KEEP" = 0 ] && [ "$FAIL" = 0 ]; then rm -rf "$S"; else echo "results kept in $S"; fi
[ "$FAIL" = 0 ]
