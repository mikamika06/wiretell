#!/usr/bin/env bash
set -euo pipefail
. "$(cd "$(dirname "$0")" && pwd)/lib.sh"

VERSION="${1:-}"
[ -n "$VERSION" ] || die "usage: packaging/build-macos.sh <version>"
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-14.0}"

mkdir -p "$DIST" "$CARGO_TARGET_DIR/universal/release"
cd "$REPO"
for t in aarch64-apple-darwin x86_64-apple-darwin; do
  need_target "$t"
  locked cargo build --release -p wiretell --target "$t" -j8
done

UNI="$CARGO_TARGET_DIR/universal/release/wiretell"
lipo -create -output "$UNI" \
  "$CARGO_TARGET_DIR/aarch64-apple-darwin/release/wiretell" \
  "$CARGO_TARGET_DIR/x86_64-apple-darwin/release/wiretell"
codesign --force --sign - "$UNI"
lipo -archs "$UNI" | grep -q x86_64 || die "universal binary lacks x86_64"
lipo -archs "$UNI" | grep -q arm64 || die "universal binary lacks arm64"
"$UNI" --version

for pair in aarch64-apple-darwin:arm64 x86_64-apple-darwin:x86_64; do
  t="${pair%%:*}"; arch="${pair##*:}"
  bin="$CARGO_TARGET_DIR/$t/release/wiretell"
  codesign --force --sign - "$bin"
  [ "$(lipo -archs "$bin")" = "$arch" ] || die "$bin is not $arch"
  pack_cli "$bin" "$DIST/wiretell-$VERSION-macos-$arch.tar.gz"
done

APP_ZIP="$DIST/Wiretell-$VERSION-macos.zip"
rm -f "$APP_ZIP"
APP_STATUS="skipped (WIRETELL_SKIP_APP set, or mac/build-app.sh missing)"
if [ -z "${WIRETELL_SKIP_APP:-}" ] && [ -f "$REPO/mac/build-app.sh" ] && grep -q WIRETELL_CLI_BIN "$REPO/mac/build-app.sh"; then
  MARK="$(mktemp)"
  if grep -q 'mac-build.lock' "$REPO/mac/build-app.sh"; then
    WRAP=()
  else
    WRAP=(locked)
  fi
  if WIRETELL_CLI_BIN="$UNI" ${WRAP[@]+"${WRAP[@]}"} bash "$REPO/mac/build-app.sh" --universal "$VERSION"; then
    APP="$(find "$REPO/dist" "$REPO/mac/build" "$REPO/mac/dist" -maxdepth 3 -type d -name Wiretell.app -newer "$MARK" 2>/dev/null | head -1 || true)"
    [ -n "$APP" ] || APP="$(find "$REPO/dist" "$REPO/mac/build" "$REPO/mac/dist" -maxdepth 3 -type d -name Wiretell.app 2>/dev/null | head -1 || true)"
    [ -n "$APP" ] || die "build-app.sh succeeded but Wiretell.app was not found"
    ditto -c -k --norsrc --keepParent "$APP" "$APP_ZIP"
    APP_STATUS="$APP"
  else
    rm -f "$MARK"
    die "mac/build-app.sh failed"
  fi
  rm -f "$MARK"
fi

sha_sums
echo "app: $APP_STATUS"
cat "$DIST/SHA256SUMS"
