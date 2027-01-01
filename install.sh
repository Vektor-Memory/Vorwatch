#!/bin/bash
# ─────────────────────────────────────────────────────────────────────────
# install.sh — installs vorwatch to /usr/local/bin and walks through
# first-time config interactively.
#
# Usage:
#   sudo bash install.sh            interactive wizard (recommended)
#   sudo bash install.sh --defaults skip prompts, write example conf as-is
#   add --with-dashboard to either  also download the pinned preview of the
#                                   web dashboard (checked by SHA-256)
#
# What it does:
#   1. Copies ./bin/vorwatch to /usr/local/bin/vorwatch
#   2. Prompts for the settings that matter (data dir, cron interval,
#      IP reputation key, email notifications) and writes
#      /etc/vorwatch/vorwatch.conf from your answers
#   3. Installs log rotation
#   4. Offers to run `vorwatch baseline` + `vorwatch install` immediately
# ─────────────────────────────────────────────────────────────────────────
set -uo pipefail

# resolve links first: npm runs this as "vorwatch-install", a link to this file
SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
MODE=wizard; WITH_UI=""
for _a in "$@"; do
  case "$_a" in
    --defaults|wizard) MODE="$_a" ;;
    --with-dashboard) WITH_UI=1 ;;
    --help|-h) echo "usage: sudo bash install.sh [--defaults] [--with-dashboard]"
      echo "  --defaults        asks nothing and keeps an existing config"
      echo "  --with-dashboard  also downloads the dashboard preview for Linux x86_64 or aarch64 from GitHub and checks its SHA-256"
      exit 0 ;;
    *) echo "install.sh: unknown option '$_a'. Nothing was installed." >&2; exit 2 ;;
  esac
done
# home folder of the person who ran sudo (or of root when run directly); never relies on $USER being set
if [ -n "${SUDO_USER:-}" ]; then RUN_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"; fi
RUN_HOME="${RUN_HOME:-${HOME:-/root}}"

if [ "$(id -u)" -ne 0 ]; then
  echo "Run with sudo: sudo bash install.sh" >&2
  exit 1
fi

# root must not write through a link someone planted in the shared folder
_no_linked_share() {   # <share folder>
  local p
  for p in "$1" "$1/ci-templates" "$1/checks-examples" "$1/rules"; do
    [ ! -L "$p" ] || { echo "[FAIL] $p is a link, so nothing was installed. Remove the link and run again." >&2; return 1; }
  done
}
_no_linked_share /usr/local/share/vorwatch || exit 1
# root writes, chmods and later deletes inside these: a folder another user owns or can write could hold their links
_root_only_dir() {   # <folder>
  [ ! -L "$1" ] || { echo "[FAIL] $1 is a link, so nothing was installed. Remove the link and run again." >&2; return 1; }
  [ -e "$1" ] || return 0
  if [ "$(stat -c %u "$1")" != 0 ] || [ $(( 8#$(stat -c %a "$1") & 022 )) -ne 0 ]; then
    echo "[FAIL] $1 belongs to another user or others can write to it, so nothing was installed. Check what it holds and remove anything you did not put there (links above all), then: sudo chown root:root $1; sudo chmod go-w $1" >&2
    return 1
  fi
}
for _d in /etc/vorwatch /usr/local/share/vorwatch /usr/local/share/vorwatch/ci-templates /usr/local/share/vorwatch/checks-examples /usr/local/share/vorwatch/rules; do
  _root_only_dir "$_d" || exit 1
done

# said first, before any question: the baseline taken at the end records no ports without ss, and nothing is
# scheduled without crontab. Install them, then run this again.
command -v ss >/dev/null 2>&1 || echo "[WARN] ss is missing, so ports and connections are not checked and the baseline will hold no ports. Install the iproute2 package first, then run this again."
command -v crontab >/dev/null 2>&1 || echo "[WARN] crontab is missing, so checks cannot be scheduled. Install cron (cronie on Fedora and Alpine-like systems) first, then run this again."
command -v python3 >/dev/null 2>&1 || echo "[WARN] python3 is missing, so most checks cannot run. Install python3 first, then run this again."
command -v python3 >/dev/null 2>&1 && ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' && echo "[WARN] python3 is older than 3.9, so some checks fail. Install Python 3.9 or newer as python3, then run this again."
# the checks read /home, /root, /opt, /srv and /var/www: a git copy of Vorwatch there brings test files that are unsafe
# on purpose, and every one of them shows as a finding about this server (the npm package has no such files)
if [ -d "$SCRIPT_DIR/parity/fixtures" ] || [ -d "$SCRIPT_DIR/tests" ]; then
  case "$SCRIPT_DIR/" in
    /home/*|/root/*|/opt/*|/srv/*|/var/www/*)
      echo "[WARN] This copy of Vorwatch is in $SCRIPT_DIR, a folder the checks read. Its test files are unsafe on purpose, so your report would list them as findings. Move it first (sudo mv $SCRIPT_DIR /usr/local/src/Vorwatch), then run install.sh from there." ;;
  esac
fi

# the dashboard: a program put next to this installer, or the pinned preview when asked for. Fetched before anything is
# installed, so a failed or changed download leaves the server as it was.
UI_SRC=""; UI_NOTICES=""
if [ -f "$SCRIPT_DIR/vorwatch-ui" ] && [ -z "$WITH_UI" ]; then
  UI_SRC="$SCRIPT_DIR/vorwatch-ui"
  echo "[WARN] Installing $SCRIPT_DIR/vorwatch-ui as the dashboard: a program put next to this installer, for example your own build. Its checksum is not checked; remove it first if you did not put it there."
fi
if [ -n "$WITH_UI" ]; then
  UI_TMP="$(mktemp -d)" || exit 1
  trap 'rm -rf "$UI_TMP"' EXIT
  # the call record goes with that folder: the data folder is not chosen yet, and the address is printed here
  VORWATCH_CLOUD_LEDGER="$UI_TMP/calls" python3 "$SCRIPT_DIR/bin/vorwatch-engines" dashboard "$UI_TMP" \
    || { echo "[FAIL] The dashboard could not be fetched and checked, so nothing was installed. Run again, or leave out --with-dashboard." >&2; exit 1; }
  UI_SRC="$UI_TMP/vorwatch-ui"; UI_NOTICES="$UI_TMP/THIRD-PARTY-NOTICES.txt"
fi

FILES="vorwatch vorwatch-apicheck vorwatch-hostaudit vorwatch-jobs vorwatch-exclude vorwatch-explain vorwatch-malware vorwatch-newthings vorwatch-domain vorwatch-dnsq vorwatch-agentaudit vorwatch-aiscan vorwatch-appscan vorwatch-artifactscan vorwatch-attackpath vorwatch-hits vorwatch-block vorwatch-routes vorwatch-ci vorwatch-cicheck vorwatch-cloud vorwatch-cloudapi vorwatch-cloudposture vorwatch-cvehistory vorwatch-callgraph vorwatch-callgraph-java vorwatch-callgraph-more vorwatch-cflow vorwatch-coderules vorwatch-coderules-more vorwatch-confscan vorwatch-csflow vorwatch-context vorwatch-dataclass vorwatch-deprisk vorwatch-dkim vorwatch-engines vorwatch-eolscan vorwatch-export vorwatch-firewall vorwatch-fleetview vorwatch-flowcore vorwatch-gcommon vorwatch-goflow vorwatch-phpflow vorwatch-rbflow vorwatch-iacrules vorwatch-tplrules vorwatch-tplexpr vorwatch-chart vorwatch-iam vorwatch-imagescan vorwatch-inventory vorwatch-javaflow vorwatch-jsflow vorwatch-ktflow vorwatch-blockflow vorwatch-rsflow vorwatch-scalaflow vorwatch-swiftflow vorwatch-k8s vorwatch-langrules vorwatch-libscan vorwatch-logins vorwatch-markup vorwatch-mcp vorwatch-notify vorwatch-notify-more vorwatch-nxcommon vorwatch-ociscan vorwatch-onboard vorwatch-pcommon vorwatch-policy vorwatch-prcomment vorwatch-projects vorwatch-probe vorwatch-pull vorwatch-sigverify vorwatch-quantum vorwatch-review vorwatch-rules vorwatch-runtime vorwatch-sarif vorwatch-sbom vorwatch-schedule vorwatch-secrets2 vorwatch-taint vorwatch-tracee vorwatch-triage vorwatch-verify vorwatch-web vorwatch-webprobe vorwatch-notify-chat vorwatch-exporter vorwatch-check vorwatch_state.py vorwatch-keycheck vorwatch-backup vorwatch-bundle vorwatch-attest vorwatch-slim vorwatch-checks vorwatch-doctor vorwatch-patterns vorwatch-cloudrules vorwatch-cloudrules.json vorwatch-behave vorwatch-xfile vorwatch-deepsecrets vorwatch-reach vorwatch-gobin vorwatch-ticketclose vorwatch-send vorwatch-morelocks vorwatch-copied vorwatch-openvex vorwatch-userflow vorwatch-ignore vorwatch-osvdb vorwatch-fixplan vorwatch-fixpr"
for f in $FILES; do
  src="$SCRIPT_DIR/bin/$f"; dst="/usr/local/bin/$f"
  if [ "$src" -ef "$dst" ]; then
    chmod 755 "$src"   # npm already linked it here
  else
    install -m 755 "$src" "$dst" || { echo "[FAIL] could not install $dst" >&2; exit 1; }
  fi
  echo "[OK] Installed $dst"
done
# library calls the JavaScript follower reads (data, not a program)
install -m 644 "$SCRIPT_DIR/bin/vorwatch-jsspecs.json" /usr/local/bin/vorwatch-jsspecs.json || { echo "[FAIL] could not install the JavaScript call list" >&2; exit 1; }
install -D -m 644 "$SCRIPT_DIR/SPEC-ATTRIBUTION.txt" /usr/local/share/vorwatch/SPEC-ATTRIBUTION.txt || { echo "[FAIL] could not install the credit for that list" >&2; exit 1; }

# the CI job templates, for: vorwatch ci --setup github|gitlab
mkdir -p /usr/local/share/vorwatch/ci-templates
install -m 644 "$SCRIPT_DIR"/ci-templates/*.yml /usr/local/share/vorwatch/ci-templates/
# example add-on checks; none is active until you add it: vorwatch checks add FILE
mkdir -p /usr/local/share/vorwatch/checks-examples
install -m 644 "$SCRIPT_DIR"/checks-examples/*.json /usr/local/share/vorwatch/checks-examples/
# starter code rules; none is used until you name it: VORWATCH_CUSTOM_RULES
mkdir -p /usr/local/share/vorwatch/rules
install -m 644 "$SCRIPT_DIR"/rules/*.json /usr/local/share/vorwatch/rules/
# a dashboard installed earlier stays on the list, so uninstall still removes it
UI_LISTED="$(grep -x -e /usr/local/bin/vorwatch-ui -e /usr/local/share/vorwatch/DASHBOARD-NOTICES.txt /usr/local/share/vorwatch/installed-files 2>/dev/null)"
# read by: vorwatch uninstall
{ for f in $FILES; do echo "/usr/local/bin/$f"; done
  echo /usr/local/bin/vorwatch-jsspecs.json
  # the shared files too, so uninstall removes these and keeps anything else put in that folder
  echo /usr/local/share/vorwatch/SPEC-ATTRIBUTION.txt
  for f in "$SCRIPT_DIR"/ci-templates/*.yml; do echo "/usr/local/share/vorwatch/ci-templates/${f##*/}"; done
  for f in "$SCRIPT_DIR"/checks-examples/*.json; do echo "/usr/local/share/vorwatch/checks-examples/${f##*/}"; done
  for f in "$SCRIPT_DIR"/rules/*.json; do echo "/usr/local/share/vorwatch/rules/${f##*/}"; done
} > /usr/local/share/vorwatch/installed-files
chmod 644 /usr/local/share/vorwatch/installed-files

if [ -n "$UI_SRC" ]; then
  install -m 755 "$UI_SRC" /usr/local/bin/vorwatch-ui || { echo "[FAIL] could not install the dashboard" >&2; exit 1; }
  echo /usr/local/bin/vorwatch-ui >> /usr/local/share/vorwatch/installed-files
  if [ -n "$UI_NOTICES" ]; then
    install -m 644 "$UI_NOTICES" /usr/local/share/vorwatch/DASHBOARD-NOTICES.txt
    echo /usr/local/share/vorwatch/DASHBOARD-NOTICES.txt >> /usr/local/share/vorwatch/installed-files
  fi
  echo "[OK] Installed /usr/local/bin/vorwatch-ui (start it yourself; it listens on this machine only)"
elif [ -n "$UI_LISTED" ]; then
  echo "$UI_LISTED" >> /usr/local/share/vorwatch/installed-files
fi

mkdir -p /etc/vorwatch
# the switch file holds no secrets; an earlier version could leave it unreadable to the user who runs the checks
if [ -f /etc/vorwatch/cloud.conf ]; then chmod 755 /etc/vorwatch; chmod 644 /etc/vorwatch/cloud.conf; fi

# root owns the config, so root can trust it; the person who ran sudo can still read it (their cron needs to),
# through their own group. Where they have no group of their own it stays theirs, so no one else can read the keys.
own_config() {
  local f=/etc/vorwatch/vorwatch.conf u="${SUDO_USER:-root}"
  if [ "$u" = root ]; then chown root:root "$f"; chmod 600 "$f"
  elif [ "$(id -gn "$u" 2>/dev/null)" = "$u" ]; then chown "root:$u" "$f"; chmod 640 "$f"
  else chown "$u" "$f"; chmod 600 "$f"; fi
}

if [ -f /etc/vorwatch/vorwatch.conf ]; then
  echo "[OK] /etc/vorwatch/vorwatch.conf already exists."
  # an earlier version left it owned by that person
  if [ -n "${SUDO_USER:-}" ] && [ "$(stat -c %U /etc/vorwatch/vorwatch.conf)" = "$SUDO_USER" ]; then own_config; fi
  # versions before 0.17 wrote it readable by everyone, keys included (an earlier --defaults install copied the example as 644)
  if [ ! -L /etc/vorwatch/vorwatch.conf ] && [ $(( 8#$(stat -c %a /etc/vorwatch/vorwatch.conf) & 07 )) -ne 0 ]; then
    # made private only when the user whose cron reads it is known here: otherwise that cron would lose the file
    if [ "${SUDO_USER:-root}" = root ] || id "$SUDO_USER" >/dev/null 2>&1; then own_config; fi
    if [ $(( 8#$(stat -c %a /etc/vorwatch/vorwatch.conf) & 4 )) -ne 0 ]; then
      echo "[WARN] Every user on this server can read /etc/vorwatch/vorwatch.conf, keys in it too. Make it readable by root and the user whose cron runs vorwatch only (for example: sudo chgrp THEIR-GROUP /etc/vorwatch/vorwatch.conf; sudo chmod 640 /etc/vorwatch/vorwatch.conf)"
    else
      echo "[OK] Made /etc/vorwatch/vorwatch.conf private: $(stat -c '%a %U:%G' /etc/vorwatch/vorwatch.conf) (it was readable by every user)"
    fi
  fi
  overwrite=""
  [ "$MODE" = "--defaults" ] || read -rp "    Overwrite it with a fresh setup? [y/N] " overwrite
  if [[ ! "$overwrite" =~ ^[Yy]$ ]]; then
    echo "[OK] Leaving existing config untouched."
    MODE="skip-conf"
  fi
fi

if [ "$MODE" = "--defaults" ]; then
  # 600 before any key is added to it
  ( umask 077; cp "$SCRIPT_DIR/vorwatch.conf.example" /etc/vorwatch/vorwatch.conf )
  own_config
  echo "[OK] Wrote /etc/vorwatch/vorwatch.conf from the example template, private (edit it by hand to change anything)"
elif [ "$MODE" != "skip-conf" ]; then
  echo
  echo "── Vorwatch setup ──────────────────────────────────────────"
  echo "Press Enter on any question to accept the default shown."
  echo

  read -rp "Data directory for baseline/alerts/state [/var/lib/vorwatch]: " ans
  VORWATCH_DIR="${ans:-/var/lib/vorwatch}"

  read -rp "Check interval, cron syntax [*/15 * * * *]: " ans
  VORWATCH_CRON_SCHEDULE="${ans:-*/15 * * * *}"

  read -rp "Threat blocklist URL [firehol level1, Enter to accept]: " ans
  VORWATCH_BLOCKLIST_URL="${ans:-https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset}"

  echo
  echo "IP reputation scoring (AbuseIPDB) grades your top-5 nginx source"
  echo "IPs 1-5 for risk. Free tier: 1000 checks/day. Leave blank to skip"
  echo "(top-5 IPs will just show as 'unrated')."
  read -rp "AbuseIPDB API key [blank = skip]: " VORWATCH_ABUSEIPDB_KEY

  echo
  echo "Email notifications: urgent alerts (blocklist hits, file tampering,"
  echo "nginx attack patterns) send immediately; everything else lands in a"
  echo "scheduled digest."
  read -rp "Enable email notifications? [y/N] " email_on

  VORWATCH_EMAIL_TO=""
  VORWATCH_EMAIL_FROM=""
  VORWATCH_RESEND_API_KEY=""
  VORWATCH_EMAIL_FREQUENCY="monday"
  VORWATCH_EMAIL_URGENT_COOLDOWN_HOURS="4"

  if [[ "$email_on" =~ ^[Yy]$ ]]; then
    read -rp "  Recipient email(s), comma-separated: " VORWATCH_EMAIL_TO
    read -rp "  Resend API key (https://resend.com, free tier available): " VORWATCH_RESEND_API_KEY
    read -rp "  From address [Vorwatch <alerts@yourdomain.com>]: " ans
    VORWATCH_EMAIL_FROM="${ans:-Vorwatch <alerts@yourdomain.com>}"
    read -rp "  Digest frequency, daily or monday [monday]: " ans
    VORWATCH_EMAIL_FREQUENCY="${ans:-monday}"
    read -rp "  Hours between repeat urgent emails of the same type [4]: " ans
    VORWATCH_EMAIL_URGENT_COOLDOWN_HOURS="${ans:-4}"
    echo "  Note: the From address's domain must be verified in your Resend"
    echo "  account, or delivery will fail."
  fi

  {
    echo "# /etc/vorwatch/vorwatch.conf — generated by install.sh $(date '+%Y-%m-%d %H:%M:%S %Z')"
    echo "# Sourced directly by the vorwatch script — plain shell variable"
    echo "# assignments. Anything left unset falls back to built-in defaults."
    echo
    echo "VORWATCH_DIR=\"$VORWATCH_DIR\""
    echo "VORWATCH_BLOCKLIST_URL=\"$VORWATCH_BLOCKLIST_URL\""
    echo "VORWATCH_BLOCKLIST_AGE_MAX=86400"
    echo "VORWATCH_CRON_SCHEDULE=\"$VORWATCH_CRON_SCHEDULE\""
    if [ -n "$VORWATCH_ABUSEIPDB_KEY" ]; then
      echo
      echo "VORWATCH_ABUSEIPDB_KEY=\"$VORWATCH_ABUSEIPDB_KEY\""
    fi
    if [ -n "$VORWATCH_EMAIL_TO" ]; then
      echo
      echo "VORWATCH_EMAIL_TO=\"$VORWATCH_EMAIL_TO\""
      echo "VORWATCH_EMAIL_FROM=\"$VORWATCH_EMAIL_FROM\""
      echo "VORWATCH_RESEND_API_KEY=\"$VORWATCH_RESEND_API_KEY\""
      echo "VORWATCH_EMAIL_FREQUENCY=\"$VORWATCH_EMAIL_FREQUENCY\""
      echo "VORWATCH_EMAIL_URGENT_COOLDOWN_HOURS=$VORWATCH_EMAIL_URGENT_COOLDOWN_HOURS"
    fi
  } | ( umask 077; cat > /etc/vorwatch/vorwatch.conf )

  own_config
  echo
  echo "[OK] Wrote /etc/vorwatch/vorwatch.conf (private: $(stat -c '%a %U:%G' /etc/vorwatch/vorwatch.conf))"
fi

# Logrotate path must match whatever VORWATCH_DIR ended up in the conf
# file (default, wizard-chosen, or an existing conf we left untouched) --
# never assume any specific user's home directory.
# A config with no VORWATCH_DIR on a new install would leave root's data in /root/.vorwatch while the steps
# below say /var/lib/vorwatch: choose once, here, so rotation and runs agree. Existing data is never moved.
if [ -f /etc/vorwatch/vorwatch.conf ] && ! grep -q '^VORWATCH_DIR=' /etc/vorwatch/vorwatch.conf \
   && [ "$(stat -c %u "$RUN_HOME" 2>/dev/null)" = 0 ] && [ ! -e "$RUN_HOME/.vorwatch" ]; then
  echo 'VORWATCH_DIR="/var/lib/vorwatch"' >> /etc/vorwatch/vorwatch.conf
fi
LOGROTATE_DIR="${VORWATCH_DIR:-}"
if [ -z "$LOGROTATE_DIR" ] && [ -f /etc/vorwatch/vorwatch.conf ]; then
  LOGROTATE_DIR=$(grep '^VORWATCH_DIR=' /etc/vorwatch/vorwatch.conf | sed -E 's/^VORWATCH_DIR="?([^"]*)"?$/\1/' | tail -n 1)
fi
# with no VORWATCH_DIR, root's cron uses root's own home and "sudo vorwatch" may use /var/lib/vorwatch (when sudo
# keeps the caller's HOME): rotate both, since the person who ran sudo does not decide which one root uses
ROOT_HOME="$(getent passwd root | cut -d: -f6)"; ROOT_HOME="${ROOT_HOME:-/root}"
if [ -z "$LOGROTATE_DIR" ]; then
  # an upgrade: an earlier version kept the data of whoever ran it in ~/.vorwatch. That folder stays in use (its
  # baseline too), so rotation and the steps below must not point at a new, empty /var/lib/vorwatch.
  if [ -f "$RUN_HOME/.vorwatch/baseline.txt" ] && [ "$RUN_HOME/.vorwatch" != "$ROOT_HOME/.vorwatch" ]; then
    LOGROTATE_DIR="$RUN_HOME/.vorwatch"; LOGROTATE_DIRS=("$RUN_HOME/.vorwatch" "$ROOT_HOME/.vorwatch" /var/lib/vorwatch)
  else LOGROTATE_DIRS=("$ROOT_HOME/.vorwatch" /var/lib/vorwatch); fi
else LOGROTATE_DIRS=("$LOGROTATE_DIR"); fi

# a rotation file changed by hand is kept: it is replaced only while it is still the one this installer wrote
ROTATE_FILE=/etc/logrotate.d/vorwatch
ROTATE_RECORD=/etc/vorwatch/logrotate.sha256
ROTATE_NEW="$(mktemp)"
[ -n "${LOGROTATE_DIRS+x}" ] || LOGROTATE_DIRS=("$LOGROTATE_DIR")
ROTATE_PATHS="$(for d in "${LOGROTATE_DIRS[@]}"; do echo "$d/alerts.log"; echo "$d/cron.log"; done)"
cat > "$ROTATE_NEW" << ROTATE_EOF
# /etc/logrotate.d/vorwatch
# Rotates vorwatch's growing log files. seen-outbound-ips.txt and
# baseline.txt are deliberately NOT here -- they're state, not logs;
# seen-outbound-ips.txt self-prunes via TTL inside \`vorwatch check\`
# instead of being truncated on a schedule.
$ROTATE_PATHS
{
    weekly
    rotate 8
    compress
    missingok
    notifempty
    copytruncate
}
ROTATE_EOF
# a file an earlier installer wrote has the same body, only other paths (and it has no record)
_rotate_body() { grep -v -e '^#' -e '/alerts\.log$' -e '/cron\.log$' "$1"; }
if [ ! -f "$ROTATE_FILE" ] || cmp -s "$ROTATE_FILE" "$ROTATE_NEW" \
   || [ "$(sha256sum < "$ROTATE_FILE")" = "$(cat "$ROTATE_RECORD" 2>/dev/null)" ] \
   || { [ ! -e "$ROTATE_RECORD" ] && head -n 1 "$ROTATE_FILE" | grep -qx '# /etc/logrotate.d/vorwatch' \
        && [ "$(_rotate_body "$ROTATE_FILE")" = "$(_rotate_body "$ROTATE_NEW")" ]; }; then
  if install -m 644 "$ROTATE_NEW" "$ROTATE_FILE"; then
    sha256sum < "$ROTATE_FILE" > "$ROTATE_RECORD"
    echo "[OK] Installed $ROTATE_FILE -> ${LOGROTATE_DIRS[*]} (weekly rotation, 8 weeks retained)"
  else
    echo "[WARN] could not write $ROTATE_FILE (is logrotate installed?): the logs will not be rotated" >&2
  fi
else
  install -m 644 "$ROTATE_NEW" /etc/vorwatch/logrotate.suggested
  echo "[OK] Kept your changed $ROTATE_FILE (the standard one is in /etc/vorwatch/logrotate.suggested)"
fi
rm -f "$ROTATE_NEW"

# what was installed, so the file watch does not report Vorwatch's own upgrade as tampering
OWN="$(for f in $FILES; do echo "/usr/local/bin/$f"; done) /usr/local/bin/vorwatch-jsspecs.json"
[ -f "$ROTATE_FILE" ] && OWN="$OWN $ROTATE_FILE"
for f in "$ROTATE_RECORD" /etc/vorwatch/logrotate.suggested; do
  if [ -f "$f" ]; then chmod 644 "$f"; OWN="$OWN $f"; fi
done
( sha256sum $OWN ) > /etc/vorwatch/installed.sha256
chmod 644 /etc/vorwatch/installed.sha256

if [ "$MODE" != "--defaults" ] && [ "$MODE" != "skip-conf" ]; then
  echo
  read -rp "Run 'vorwatch baseline' and 'vorwatch install' now? [Y/n] " finish
  if [[ ! "$finish" =~ ^[Nn]$ ]]; then
    # root runs the checks, so root owns the config (root's cron skips one owned by someone else)
    chown root:root /etc/vorwatch/vorwatch.conf
    /usr/local/bin/vorwatch baseline
    if ! /usr/local/bin/vorwatch install; then
      echo "[FAIL] Setup is not complete: no checks are scheduled (see above). Fix that, then run: sudo vorwatch install" >&2
      exit 1
    fi
    echo
    echo "[OK] Setup complete. Next: sudo vorwatch check, then sudo vorwatch report"
    exit 0
  fi
fi


echo
# an upgrade: a new baseline would accept every change made since the last good one
_old_baseline=""
for d in "${LOGROTATE_DIRS[@]}"; do [ -f "$d/baseline.txt" ] && _old_baseline=1; done
if [ "$MODE" = "skip-conf" ] && [ -n "$_old_baseline" ]; then
  echo "Upgrade done. Keep your baseline. Next:"
  echo "  sudo vorwatch check       # compare this server with what was recorded"
  echo "  sudo vorwatch report      # read what it found"
  echo "  sudo vorwatch status      # confirm the schedule is still set"
  exit 0
fi
echo "Next steps, as root so your runs and cron share one data folder:"
if ! grep -q '^VORWATCH_DIR=' /etc/vorwatch/vorwatch.conf 2>/dev/null; then
  echo "  echo 'VORWATCH_DIR=\"/var/lib/vorwatch\"' | sudo tee -a /etc/vorwatch/vorwatch.conf"
fi
echo "  sudo chown root:root /etc/vorwatch/vorwatch.conf"
echo "  sudo vorwatch baseline    # record what is normal now"
echo "  sudo vorwatch check       # run all checks once (a few minutes, silent until done)"
echo "  sudo vorwatch report      # read what it found"
echo "  sudo vorwatch install     # run the checks every 15 minutes"
echo "  sudo vorwatch status      # confirm it is set up"
