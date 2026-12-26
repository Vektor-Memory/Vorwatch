#!/usr/bin/env bash
# build an .rpm (Fedora, RHEL family). Run where rpmbuild is installed:  bash build-rpm.sh OUTDIR
# bash build-rpm.sh OUTDIR --spec-only  writes vorwatch.spec and the staged tree without building.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
[ $# -ge 1 ] || { echo "use: build-rpm.sh OUTDIR [--spec-only]" >&2; exit 2; }
mkdir -p "$1"
out="$(cd "$1" && pwd)"
version=$(sed -n 's/^ *"version": *"\([^"]*\)".*/\1/p' "$here/../../package.json")
rm -rf "$out/tree"
bash "$here/stage.sh" "$out/tree"
cat > "$out/vorwatch.spec" <<SPEC
Name:           vorwatch
Version:        $version
Release:        1
Summary:        Lightweight server anomaly and vulnerability alerts
License:        Apache-2.0
BuildArch:      noarch
Requires:       bash, python3, curl, iproute
AutoReqProv:    no
# the helpers are scripts run in place: leave their first lines and bytes alone
%global __brp_mangle_shebangs %{nil}
%global __brp_python_bytecompile %{nil}

%description
Watches files, ports, processes and packages and reports what changed. It only alerts.

%install
cp -a $out/tree/. %{buildroot}/

%post
install -d -m 750 /var/lib/vorwatch

%files
%attr(755,root,root) /usr/bin/vorwatch*
/usr/share/vorwatch
%doc /usr/share/doc/vorwatch
%dir /etc/vorwatch
%config(noreplace) %attr(600,root,root) /etc/vorwatch/vorwatch.conf
%config(noreplace) /etc/logrotate.d/vorwatch
/usr/lib/systemd/system/vorwatch*
SPEC
if [ "${2:-}" = "--spec-only" ]; then echo "wrote $out/vorwatch.spec"; exit 0; fi
command -v rpmbuild >/dev/null 2>&1 || { echo "rpmbuild is not installed" >&2; exit 3; }
rpmbuild -bb --define "_topdir $out/rpmbuild" --define "_rpmdir $out" "$out/vorwatch.spec"
