#!/usr/bin/env bash
set -euo pipefail
. "$(cd "$(dirname "$0")" && pwd)/lib.sh"

VERSION="${1:-}"
[ -n "$VERSION" ] || die "usage: packaging/build-linux.sh <version>"
GLIBC="${WIRETELL_GLIBC:-2.28}"

command -v zig >/dev/null || die "zig is required (brew install zig)"
command -v cargo-zigbuild >/dev/null || locked cargo install cargo-zigbuild --locked -j8

mkdir -p "$DIST"
cd "$REPO"
ulimit -n 4096
for pair in x86_64:x86_64 aarch64:aarch64; do
  arch="${pair%%:*}"
  target="$arch-unknown-linux-gnu"
  need_target "$target"
  locked cargo zigbuild --release -p wiretell --target "$target.$GLIBC" -j8
  bin="$CARGO_TARGET_DIR/$target/release/wiretell"
  file "$bin"
  pack_cli "$bin" "$DIST/wiretell-$VERSION-linux-$arch.tar.gz"
done

sha_sums
cat "$DIST/SHA256SUMS"
