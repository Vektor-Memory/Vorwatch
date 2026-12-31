#!/usr/bin/env bash
# copy the package files into a filesystem tree (used by build-deb.sh and build-rpm.sh):  bash stage.sh DESTDIR
set -euo pipefail
integ="$(cd "$(dirname "$0")/.." && pwd)"
pkg="$integ/.."
d="$1"
umask 022
mkdir -p "$d/usr/bin" "$d/usr/share/vorwatch/ci-templates" "$d/usr/share/doc/vorwatch" "$d/etc/vorwatch" \
         "$d/etc/logrotate.d" "$d/usr/lib/systemd/system"
for f in "$pkg"/bin/vorwatch "$pkg"/bin/vorwatch-* "$pkg"/bin/vorwatch_state.py; do install -m 755 "$f" "$d/usr/bin/"; done
install -m 644 "$pkg"/ci-templates/*.yml "$d/usr/share/vorwatch/ci-templates/"
mkdir -p "$d/usr/share/vorwatch/checks-examples" "$d/usr/share/vorwatch/rules"
install -m 644 "$pkg"/checks-examples/*.json "$d/usr/share/vorwatch/checks-examples/"
install -m 644 "$pkg"/rules/*.json "$d/usr/share/vorwatch/rules/"
install -m 644 "$pkg/SPEC-ATTRIBUTION.txt" "$d/usr/share/vorwatch/"
install -m 644 "$pkg/LICENSE" "$d/usr/share/doc/vorwatch/copyright"
install -m 644 "$pkg/vorwatch.conf.example" "$d/usr/share/doc/vorwatch/"
printf '%s\n' '# Vorwatch settings; all of them are listed in /usr/share/doc/vorwatch/vorwatch.conf.example' \
  'VORWATCH_DIR=/var/lib/vorwatch' > "$d/etc/vorwatch/vorwatch.conf"
chmod 600 "$d/etc/vorwatch/vorwatch.conf"
install -m 644 "$integ/logrotate/vorwatch" "$d/etc/logrotate.d/vorwatch"
install -m 644 "$integ"/systemd/*.service "$integ"/systemd/*.timer "$d/usr/lib/systemd/system/"
