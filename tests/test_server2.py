"""one useradd is one account alert; 0.0.0.0 ports are reported without ufw. Fake commands and a temp tree only."""
import os
import subprocess
import sys

if os.name == "nt":
    print("SKIP  runs the shell functions of a Linux server tool")
    sys.exit(0)
V = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch")
SCRIPT = r'''# usage: test.sh <path to vorwatch>. Fake commands and a mktemp tree only.
V=$1; T=$(mktemp -d); DIR=$T; fail=0
fn() { sed -n "/^$1() *{/,/^}/p" "$V"; }
for f in _account_alert _account_flush alert _sshd_lines _nft_blocks_input _ipt_blocks_input _firewall_findings _exposure_filter check_exposure compare_state check_process_files; do eval "$(fn $f)"; done
_allowed() { return 1; }; _attack_tag() { :; }; _save_state() { printf '%s\n' "$2" > "$1"; }
ok() { if eval "$2"; then echo "PASS $1"; else echo "FAIL $1"; fail=1; fi; }
LOG=$T/log; ATTACK_TAGS=false
reset() { : > "$LOG"; RUN_ALERTS=""; }

reset; ACCT_GROUP=1; ACCT_BUF=""
alert "new /etc/passwd account(s) look suspicious (human shell or reserved uid): bob(shell=/bin/sh) "
alert "new /etc/shadow entry not matched to a routine new account: bob "
for f in passwd passwd- shadow shadow- group group- gshadow gshadow- subuid subgid; do alert "FILE-WATCH: changed contents: /etc/$f"; done
alert "INVENTORY-WATCH: added account bob"
alert "FILE-WATCH: added /etc/cron.d/x"
type _account_flush >/dev/null 2>&1 && _account_flush
ok "useradd gives one account alert" '[ "$(grep -c . "$LOG")" = 2 ] && grep -q "ACCOUNT-WATCH.*bob" "$LOG"'
ok "other file alert kept" 'grep -q "ALERT: FILE-WATCH: added /etc/cron.d/x" "$LOG"'

EXPOSURE_CHECKS=true; FW=""; SUDO_OK=1
ss() { echo "LISTEN 0 128 0.0.0.0:8080 0.0.0.0:*"; }
sudo() { shift; case "$1" in true) return 0 ;; nft) printf '%s\n' "$FW" ;; iptables) echo "-P INPUT ACCEPT" ;; *) return 127 ;; esac; }
command() { [ "$1 $2" = "-v ufw" ] && return 1; [ "$1 $2" = "-v ss" ] && return 0; builtin command "$@"; }
FW='table ip filter {
 chain INPUT {
  type filter hook input priority filter; policy accept;
 }
 chain FORWARD {
  type filter hook forward priority filter; policy drop;
  counter jump DOCKER-USER
 }
}'
reset; : > "$T/exposure-state.txt"; check_exposure
ok "0.0.0.0 reported without ufw" 'grep -q "Port 8080" "$LOG"'
ok "empty iptables-nft input = firewall off" '[ -n "$(_firewall_findings)" ]'
FW=${FW/policy accept;/policy drop;}
reset; : > "$T/exposure-state.txt"; check_exposure
ok "quiet when input is dropped" '! grep -q Port "$LOG"'
unset -f command sudo ss

mkdir -p "$T/r/proc/7"; ln -s "/usr/local/bin/x (deleted)" "$T/r/proc/7/exe"
PROC_WATCH=true; SYS_ROOT=$T/r; reset; : > "$T/proc-state.txt"; check_process_files
ok "deleted program under /usr/local" 'grep -q "/usr/local/bin/x" "$LOG"'

mkdir -p "$T/r/etc/ssh/sshd_config.d"; echo "Include /etc/ssh/sshd_config.d/*.conf" > "$T/r/etc/ssh/sshd_config"
echo "PermitRootLogin yes" > "$T/r/etc/ssh/sshd_config.d/a.conf"
sudo() { return 1; }
ok "sshd Include followed" '_sshd_lines "$T/r/etc/ssh/sshd_config" | grep -qx "permitrootlogin yes"'
echo "fail=$fail"; exit $fail
'''
sys.exit(subprocess.run(["bash", "-c", SCRIPT, "test_server2", V], timeout=60).returncode)
