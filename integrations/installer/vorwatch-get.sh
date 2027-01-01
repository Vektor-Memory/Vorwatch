#!/bin/sh
# Verified installer. Fetches a Vorwatch package, checks its SHA-256 BEFORE unpacking, then runs install.sh --defaults.
#   sh vorwatch-get.sh --url https://YOUR-HOST/vorwatch.tgz --sha256 HEX
#   sh vorwatch-get.sh --file ./vorwatch.tgz --sha256 HEX [--unpack-only DIR]
# Take HEX from a place you trust that is not the download server. Everything is inside main(), so a
# half-downloaded copy of this script does nothing.
set -eu

die() { echo "vorwatch-get: $*" >&2; exit 1; }

main() {
  url="" file="" want="" unpack=""
  while [ $# -gt 0 ]; do
    [ $# -ge 2 ] || die "$1 needs a value"
    case "$1" in
      --url) url="$2" ;;
      --file) file="$2" ;;
      --sha256) want="$2" ;;
      --unpack-only) unpack="$2" ;;
      *) die "unknown option $1" ;;
    esac
    shift 2
  done
  want=$(printf '%s' "$want" | tr 'A-F' 'a-f')
  case "$want" in *[!0-9a-f]*) die "--sha256 is not hexadecimal" ;; esac
  [ ${#want} -eq 64 ] || die "--sha256 (64 characters) is required"
  if [ -n "$url" ]; then [ -z "$file" ] || die "give exactly one of --url or --file"
  else [ -n "$file" ] || die "give exactly one of --url or --file"; fi
  [ -n "$unpack" ] || [ "$(id -u)" = 0 ] || die "installing needs root (or use --unpack-only DIR)"
  command -v sha256sum >/dev/null 2>&1 || die "sha256sum is needed"

  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  if [ -n "$url" ]; then
    case "$url" in https://*) ;; *) die "only https addresses are used" ;; esac
    command -v curl >/dev/null 2>&1 || die "curl is needed"
    curl --proto '=https' --proto-redir '=https' -fsSL --max-time 300 -o "$work/pkg.tgz" "$url" || die "download failed"
  else
    cp -- "$file" "$work/pkg.tgz" || die "cannot read $file"
  fi
  got=$(sha256sum "$work/pkg.tgz" | cut -d' ' -f1)
  [ "$got" = "$want" ] || die "checksum does not match (got $got); nothing was unpacked or installed"

  # even a matching archive may not write outside its folder or hold links
  tar -tzf "$work/pkg.tgz" > "$work/names" || die "not a gzip tar archive"
  if grep -Eq '^/|(^|/)\.\.(/|$)' "$work/names"; then die "the archive has unsafe paths"; fi
  tar -tvzf "$work/pkg.tgz" > "$work/list"
  if grep -q '^[^-d]' "$work/list"; then die "the archive has links or special files"; fi
  mkdir "$work/x"
  tar -xzf "$work/pkg.tgz" -C "$work/x" --no-same-owner
  src=""
  for d in "$work/x" "$work"/x/*; do
    if [ -f "$d/install.sh" ] && [ -f "$d/bin/vorwatch" ]; then src="$d"; break; fi
  done
  [ -n "$src" ] || die "the archive is not a Vorwatch package"
  if [ -n "$unpack" ]; then
    mkdir -p "$unpack"
    cp -R "$src"/. "$unpack"/
    echo "checksum matched; unpacked to $unpack"
    return 0
  fi
  # </dev/null: an existing vorwatch.conf is kept
  bash "$src/install.sh" --defaults </dev/null
  chmod 600 /etc/vorwatch/vorwatch.conf
  echo "installed. Next: sudo vorwatch baseline && sudo vorwatch install"
}

main "$@"
