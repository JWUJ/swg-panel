#!/usr/bin/env bash
# Build nfqws2 (bol-van/zapret2) for linux/amd64 and linux/arm64 inside an Alpine musl container
# so the resulting binary is statically linked and portable across bare-metal Linux hosts.
# Usage: ./build.sh <out_dir> <arch: amd64|arm64>
set -euo pipefail

UPSTREAM_REPO="https://github.com/bol-van/zapret2"
UPSTREAM_REF="${ZAPRET2_REF:-master}"
OUT_DIR="${1:?usage: $0 <out_dir> <arch>}"
ARCH="${2:-amd64}"

case "$ARCH" in
  amd64) PLATFORM="linux/amd64" ;;
  arm64) PLATFORM="linux/arm64" ;;
  *) echo "unsupported arch: $ARCH" >&2; exit 1 ;;
esac

mkdir -p "$OUT_DIR"
OUT_ABS="$(cd "$OUT_DIR" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

for i in 1 2 3 4 5; do
  git clone --depth=1 --branch "$UPSTREAM_REF" "$UPSTREAM_REPO" "$WORK/src" && break \
    || { echo "git clone zapret2 failed (attempt $i) — retrying"; sleep 3; rm -rf "$WORK/src"; }
done

docker run --rm --platform "$PLATFORM" \
  -v "$WORK/src:/src:ro" \
  -v "$OUT_ABS:/out" \
  alpine:3.21 sh -euxc '
    apk add --no-cache build-base pkgconf linux-headers \
      libnetfilter_queue-dev libnetfilter_queue-static \
      libnfnetlink-dev libnfnetlink-static \
      libmnl-dev libmnl-static \
      zlib-dev zlib-static \
      luajit-dev
    cp -a /src /tmp/zapret2
    cd /tmp/zapret2/nfq2
    make LDFLAGS="-static-libgcc"
    strip nfqws2 || true
    install -m 0755 nfqws2 "/out/zapret2-linux-'"$ARCH"'"
    mkdir -p /out/lua
    cp -a /tmp/zapret2/lua/*.lua /out/lua/ 2>/dev/null || true
  '

echo "[zapret2] built: $OUT_ABS/zapret2-linux-$ARCH  sha256 $(sha256sum "$OUT_ABS/zapret2-linux-$ARCH" | cut -d' ' -f1)"
