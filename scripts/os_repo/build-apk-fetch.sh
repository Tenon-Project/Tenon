#!/bin/sh
# Reproducible release tooling: ordinary Go TLS client, no private keys or CGO.
set -eu
out=$1; shift
case "$out" in /*) ;; *) echo 'absolute output path required' >&2;exit 2;; esac
mkdir -p "$out"
cd "$(dirname "$0")/../../gateway"
for arch in "$@"; do
 case "$arch" in amd64|arm64|riscv64|loong64) target=$arch; arm=;mips=;; armv7) target=arm;arm=7;mips=;; mips|mipsle) target=$arch;arm=;mips=softfloat;; *) exit 2;; esac
 CGO_ENABLED=0 GOOS=linux GOARCH="$target" GOARM="$arm" GOMIPS="$mips" go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o "$out/wget-$arch" ./cmd/tenon-apk-fetch
done
(cd "$out" && sha256sum wget-* > SHA256SUMS)
