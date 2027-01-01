#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"

VERSION="0.1.0"
UNIVERSAL=0
for arg in "$@"; do
  case "$arg" in
    --universal) UNIVERSAL=1 ;;
    --version=*) VERSION="${arg#--version=}" ;;
    -*) echo "usage: build-app.sh [--universal] [version]" >&2; exit 2 ;;
    *) VERSION="$arg" ;;
  esac
done

LOCK="${WIRETELL_BUILD_LOCK:-$HOME/rattle-work/tattle/.mac-build.lock}"
locked() {
  if command -v flock >/dev/null 2>&1 && [ -d "$(dirname "$LOCK")" ]; then
    flock "$LOCK" "$@"
  else
    "$@"
  fi
}

MIN_OS=14.4
APP=build/Wiretell.app
BIN=build/Wiretell.bin
mkdir -p build
rm -f "$BIN"

if [ "$UNIVERSAL" = 1 ]; then
  for arch in arm64 x86_64; do
    locked swift build -c release -j 8 --triple "$arch-apple-macosx$MIN_OS" --scratch-path ".build/$arch"
  done
  lipo -create \
    "$(swift build -c release --triple arm64-apple-macosx$MIN_OS --scratch-path .build/arm64 --show-bin-path)/Wiretell" \
    "$(swift build -c release --triple x86_64-apple-macosx$MIN_OS --scratch-path .build/x86_64 --show-bin-path)/Wiretell" \
    -output "$BIN"
else
  locked swift build -c release -j 8
  cp "$(swift build -c release --show-bin-path)/Wiretell" "$BIN"
fi

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
mv "$BIN" "$APP/Contents/MacOS/Wiretell"
strip -x "$APP/Contents/MacOS/Wiretell" 2>/dev/null || true

ICON_KEY=""
if [ -f Resources/AppIcon.icns ]; then
  cp Resources/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"
  ICON_KEY="<key>CFBundleIconFile</key><string>AppIcon</string>"
fi

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleExecutable</key><string>Wiretell</string>
  <key>CFBundleIdentifier</key><string>dev.wiretell.app</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>Wiretell</string>
  <key>CFBundleDisplayName</key><string>Wiretell</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>${VERSION}</string>
  <key>CFBundleVersion</key><string>${VERSION}</string>
  <key>LSMinimumSystemVersion</key><string>${MIN_OS}</string>
  <key>LSUIElement</key><true/>
  <key>LSApplicationCategoryType</key><string>public.app-category.developer-tools</string>
  <key>NSHighResolutionCapable</key><true/>
  ${ICON_KEY}
</dict>
</plist>
PLIST

if [ -n "${WIRETELL_CLI_BIN:-}" ]; then
  mkdir -p "$APP/Contents/Resources/bin"
  cp "$WIRETELL_CLI_BIN" "$APP/Contents/Resources/bin/wiretell"
  chmod 755 "$APP/Contents/Resources/bin/wiretell"
fi

codesign --force --sign "${WIRETELL_SIGN_ID:--}" --timestamp=none "$APP" >/dev/null

echo "$APP $(du -sh "$APP" | cut -f1) $(lipo -archs "$APP/Contents/MacOS/Wiretell")"
