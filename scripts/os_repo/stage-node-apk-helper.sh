#!/bin/sh
# Release preparation only: add one architecture's verified helper to an EMPTY node source staging area.
# The full staged source tarball's SHA256 is then registered with the regular signed/approved release.
set -eu
test "$#" = 3 || exit 64
src=$1; arch=$2; dest=$3
case "$src:$dest" in /*:/*) ;; *) exit 64;; esac
case "$arch" in amd64|arm64|armv7|mips|mipsle|riscv64|loong64) ;; *) exit 64;; esac
[ -f "$dest/node_agent/__init__.py" ] && [ ! -e "$dest/libexec/tenon-apk" ] || exit 65
name=wget-$arch
digest=$(awk -v n="$name" '$2==n {print $1}' "$src/SHA256SUMS")
[ "${#digest}" -eq 64 ] || exit 65
(cd "$src"; printf '%s  %s\n' "$digest" "$name" | sha256sum -c - >/dev/null)
mkdir -p "$dest/libexec"; mkdir -m 0755 "$dest/libexec/tenon-apk"
install -m 0555 "$src/$name" "$dest/libexec/tenon-apk/wget"
printf '%s  wget\n' "$digest" >"$dest/libexec/tenon-apk/SHA256SUMS"
chmod 0444 "$dest/libexec/tenon-apk/SHA256SUMS"
