#!/usr/bin/env bash
# build a .deb (Debian, Ubuntu). Run on Linux:  bash build-deb.sh OUTDIR
# Nothing is enabled on install: run "vorwatch baseline", then "systemctl enable --now vorwatch.timer".
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
[ $# -eq 1 ] || { echo "use: build-deb.sh OUTDIR" >&2; exit 2; }
mkdir -p "$1"
out="$(cd "$1" && pwd)"
version=$(sed -n 's/^ *"version": *"\([^"]*\)".*/\1/p' "$here/../../package.json")
tree=$(mktemp -d)
trap 'rm -rf "$tree"' EXIT
chmod 755 "$tree"
bash "$here/stage.sh" "$tree"
mkdir -p "$tree/DEBIAN"
cat > "$tree/DEBIAN/control" <<CONTROL
Package: vorwatch
Version: $version
Section: admin
Priority: optional
Architecture: all
Depends: bash, python3 (>= 3.8), curl, iproute2
Recommends: cron | systemd, logrotate
Maintainer: ${VORWATCH_MAINTAINER:-Vorwatch <packages@example.invalid>}
Description: lightweight server anomaly and vulnerability alerts
 Watches files, ports, processes and packages and reports what changed.
 It only alerts; it never blocks or changes anything.
CONTROL
printf '%s\n' /etc/vorwatch/vorwatch.conf /etc/logrotate.d/vorwatch > "$tree/DEBIAN/conffiles"
cat > "$tree/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e
install -d -m 750 /var/lib/vorwatch
POSTINST
chmod 755 "$tree/DEBIAN/postinst"
dpkg-deb --root-owner-group --build "$tree" "$out/vorwatch_${version}_all.deb"
