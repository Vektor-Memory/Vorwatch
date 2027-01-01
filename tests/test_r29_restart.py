"""libraries replaced under running processes: made-up /proc trees, stubbed id and sudo. Nothing is restarted."""
import os
import subprocess
import sys

if os.name == "nt":
    print("SKIP  runs the shell functions of a Linux server tool")
    sys.exit(0)
V = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch")
SCRIPT = r'''V=$1; T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; DIR=$T; fail=0
fn() { sed -n "/^$1() *{/,/^}/p" "$V"; }
for f in compare_state check_restart_needed; do eval "$(fn $f)"; done
alert() { echo "$1" >> "$T/log"; }; _save_state() { printf '%s\n' "$2" > "$1"; }
FAKE_UID=0; id() { echo "$FAKE_UID"; }; sudo() { [ "$FAKE_UID" = 0 ] || return 1; shift; "$@"; }
systemctl() { echo RESTARTED >> "$T/bad"; }; kill() { echo KILLED >> "$T/bad"; }
# proc 99 stands for one whose maps cannot be read (works as root too)
grep() { case "$*" in */proc/99/maps) return 2 ;; esac; command grep "$@"; }
ok() { if eval "$2"; then echo "PASS $1"; else echo "FAIL $1"; cat "$T/log"; fail=1; fi; }
reset() { : > "$T/log"; rm -f "$T/restart-state.txt"; rm -rf "$T/r"; }
proc() { mkdir -p "$T/r/proc/$1"; printf '0::%s\n' "$2" > "$T/r/proc/$1/cgroup"; echo "$3" > "$T/r/proc/$1/comm"; : > "$T/r/proc/$1/maps"; }
map() { printf '7f00-7f10 %s 00000000 08:01 42                 %s\n' "$2" "$3" >> "$T/r/proc/$1/maps"; }
PROC_WATCH=true; SYS_ROOT=$T/r

reset
proc 10 /system.slice/nginx.service nginx; map 10 r-xp "/usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)"
proc 11 /system.slice/nginx.service nginx; map 11 r-xp "/usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)"; map 11 r-xp "/lib/x86_64-linux-gnu/libc.so.6 (deleted)"
proc 12 /user.slice/session-4.scope myapp; map 12 r-xp "/opt/my app/libz.so (deleted)"
proc 13 /system.slice/quiet.service quiet; map 13 r-xp /usr/lib/libssl.so.3
map 13 rw-s "/usr/lib/libdata.so (deleted)"; map 13 r-xp "/tmp/x.so (deleted)"; map 13 r-xp "/memfd:jit (deleted)"; map 13 r--p "/usr/lib/locale/locale-archive (deleted)"
check_restart_needed
ok "grouped by service, first run reports" 'grep -qx "PROCESS-WATCH: restart to load updated libraries: nginx.service (libc.so.6, libssl.so.3)" "$T/log"'
ok "no unit: program name" 'grep -qx "PROCESS-WATCH: restart to load updated libraries: program myapp (libz.so)" "$T/log"'
ok "nothing else listed" '[ "$(wc -l < "$T/log")" = 2 ]'
: > "$T/log"; check_restart_needed
ok "told once" '[ ! -s "$T/log" ]'

reset; proc 10 /system.slice/nginx.service nginx; map 10 r-xp /usr/lib/libssl.so.3; check_restart_needed
ok "clean tree is quiet" '[ ! -s "$T/log" ]'

# /proc/PID/cgroup lines as systemd 255 wrote them (Ubuntu 24.04, throwaway container, libssl reinstalled under the services)
reset
proc 20 '/system.slice/system-vw.slice/vw@a\x2db.service' python3; map 20 r-xp "/usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)"
proc 21 /user.slice/user-1001.slice/user@1001.service/app.slice/mine.service python3; map 21 r-xp "/usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)"
proc 22 /user.slice/user-1001.slice/user@1001.service/init.scope systemd; map 22 r-xp "/usr/lib/x86_64-linux-gnu/libcrypto.so.3 (deleted)"
proc 23 /system.slice/sess1.scope python3; map 23 r-xp "/usr/lib/x86_64-linux-gnu/libz.so.1.3 (deleted)"
check_restart_needed
ok "escaped unit name kept" 'grep -qxF "PROCESS-WATCH: restart to load updated libraries: vw@a\x2db.service (libssl.so.3)" "$T/log"'
ok "user service told apart" 'grep -qx "PROCESS-WATCH: restart to load updated libraries: mine.service of user@1001.service (libssl.so.3)" "$T/log"'
ok "user manager itself: program" 'grep -qx "PROCESS-WATCH: restart to load updated libraries: program systemd (libcrypto.so.3)" "$T/log"'
ok "scope: program" 'grep -qx "PROCESS-WATCH: restart to load updated libraries: program python3 (libz.so.1.3)" "$T/log"'

reset; FAKE_UID=1000; proc 10 /system.slice/nginx.service nginx; map 10 r-xp "/usr/lib/libssl.so.3 (deleted)"; check_restart_needed
ok "not root: not checked" 'grep -q "^PROCESS-WATCH: not checked: " "$T/log" && ! grep -q nginx "$T/log"'
FAKE_UID=0

reset; proc 99 /system.slice/a.service a; check_restart_needed
ok "no maps readable: not checked" 'grep -q "^PROCESS-WATCH: not checked: libraries" "$T/log"'
reset; proc 10 /system.slice/nginx.service nginx; map 10 r-xp "/usr/lib/libssl.so.3 (deleted)"; proc 99 /system.slice/a.service a; check_restart_needed
ok "one unreadable: said, the rest listed" 'grep -q "not checked: some processes" "$T/log" && grep -q "nginx.service (libssl.so.3)" "$T/log"'

reset; PROC_WATCH=false; check_restart_needed
ok "switched off" '[ ! -s "$T/log" ] && [ ! -f "$T/restart-state.txt" ]'
ok "nothing restarted or stopped" '[ ! -e "$T/bad" ]'
exit $fail
'''
p = subprocess.run(["bash", "-s", V], input=SCRIPT, capture_output=True, text=True, timeout=120)
print(p.stdout + p.stderr)
sys.exit(p.returncode)
