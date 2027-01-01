#!/usr/bin/env bash
set -euo pipefail
. "$(cd "$(dirname "$0")/.." && pwd)/lib.sh"

VERSION="${1:-}"
[ -n "$VERSION" ] || die "usage: packaging/homebrew/test-local.sh <version>"
TAP=wiretell-local/test
ARCH="$(uname -m)"
CLI="$DIST/wiretell-$VERSION-macos-$ARCH.tar.gz"
APP="${WIRETELL_APP_ZIP:-$DIST/Wiretell-$VERSION-macos.zip}"
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_ANALYTICS=1 HOMEBREW_NO_ENV_HINTS=1

[ -f "$CLI" ] || die "missing $CLI"
brew list --formula | grep -qx wiretell && die "a wiretell formula is already installed; not touching it"
brew list --cask | grep -qx wiretell && die "a wiretell cask is already installed; not touching it"
brew tap | grep -qx "$TAP" && die "tap $TAP already exists"

devmode_before="$(git -C "$(brew --repository)" config --get homebrew.devcmdrun || true)"
work="$(mktemp -d)"
formula_installed=""
cask_installed=""
tapped=""
cleanup() {
  [ -z "$cask_installed" ] || brew uninstall --cask "$TAP/wiretell" || true
  [ -z "$formula_installed" ] || brew uninstall --formula "$TAP/wiretell" || true
  [ -z "$tapped" ] || { brew untrust "$TAP" >/dev/null 2>&1 || true; brew untap "$TAP" || true; }
  rm -rf "$work"
  [ "$devmode_before" = true ] || brew developer off >/dev/null 2>&1 || true
}
trap cleanup EXIT

brew tap-new --no-git "$TAP" >/dev/null
tapped=1
brew trust "$TAP" >/dev/null 2>&1 || true
tapdir="$(brew --repository "$TAP")"
mkdir -p "$tapdir/Formula" "$tapdir/Casks"

cp "$REPO/packaging/homebrew/wiretell.rb" "$tapdir/Formula/wiretell.rb"
cp "$REPO/packaging/homebrew/Casks/wiretell.rb" "$tapdir/Casks/wiretell.rb"
brew style "$tapdir/Formula/wiretell.rb" "$tapdir/Casks/wiretell.rb" || die "brew style failed"

cli_sha="$(shasum -a 256 "$CLI" | cut -d' ' -f1)"
sed -E \
  -e "s|url \"[^\"]*macos-$ARCH.tar.gz\"|url \"file://$CLI\"|" \
  -e "/macos-$ARCH.tar.gz/{n;s|sha256 \"[^\"]*\"|sha256 \"$cli_sha\"|;}" \
  -e "s|^( *version )\"[^\"]*\"|\1\"$VERSION\"|" \
  "$REPO/packaging/homebrew/wiretell.rb" > "$tapdir/Formula/wiretell.rb"
grep -q '^  version ' "$tapdir/Formula/wiretell.rb" || sed -i '' "/^  license /i\\
  version \"$VERSION\"
" "$tapdir/Formula/wiretell.rb"

formula_installed=1
if ! brew install --formula "$TAP/wiretell" 2>&1 | tee "$work/install.log"; then
  grep -q 'Command Line Tools are' "$work/install.log" || die "brew install failed"
  [ "$(uname -m)" = arm64 ] && [ "$(sw_vers -productVersion | cut -d. -f1)" = 27 ] || die "bottle fallback only knows arm64 macOS 27"
  echo "NOTE: this Mac's Command Line Tools are outdated, so brew refuses every source-type formula; installing through a local bottle instead"
  tag=arm64_golden_gate
  keg="$work/bottle/wiretell/$VERSION"
  mkdir -p "$keg/bin" "$keg/.brew"
  tar -C "$keg/bin" -xzf "$CLI" ./wiretell
  cp "$tapdir/Formula/wiretell.rb" "$keg/.brew/wiretell.rb"
  bottle="$work/wiretell-$VERSION.$tag.bottle.tar.gz"
  COPYFILE_DISABLE=1 tar -C "$work/bottle" -czf "$bottle" wiretell
  bottle_sha="$(shasum -a 256 "$bottle" | cut -d' ' -f1)"
  sed -i '' "/^  license /a\\
\\
  bottle do\\
    root_url \"file://$work\"\\
    sha256 cellar: :any_skip_relocation, $tag: \"$bottle_sha\"\\
  end
" "$tapdir/Formula/wiretell.rb"
  HOMEBREW_NO_VERIFY_ATTESTATIONS=1 brew install --formula "$TAP/wiretell"
fi
bin="$(brew --prefix)/bin/wiretell"
"$bin" --version
(
  mkdir "$work/project"
  cd "$work/project"
  WIRETELL_HOME="$work/home" "$bin" run curl -s https://example.com -o /dev/null
  WIRETELL_HOME="$work/home" "$bin" log | grep example.com
)
echo "PASS: formula"
brew uninstall --formula "$TAP/wiretell"
formula_installed=""

if [ -f "$APP" ]; then
  app_sha="$(shasum -a 256 "$APP" | cut -d' ' -f1)"
  sed -E \
    -e "s|url \"[^\"]*\"|url \"file://$APP\"|" \
    -e 's|args: *\["undo"\]|args:         ["where"]|' \
    -e 's|"dev.wiretell.app"|"dev.wiretell.test-none"|' \
    -e "s|^( *sha256 )\"[^\"]*\"|\1\"$app_sha\"|" \
    -e "s|^( *version )\"[^\"]*\"|\1\"$VERSION\"|" \
    "$REPO/packaging/homebrew/Casks/wiretell.rb" > "$tapdir/Casks/wiretell.rb"
  grep -q '\["where"\]' "$tapdir/Casks/wiretell.rb" || die "the test cask would run the real undo; stopping"
  [ ! -e "$work/apps/Wiretell.app" ] || die "unexpected app in temp dir"
  mkdir "$work/apps"
  link="$(brew --prefix)/bin/wiretell"
  [ ! -e "$link" ] && [ ! -L "$link" ] || die "$link already exists; not touching it"
  cask_installed=1
  brew install --cask --appdir="$work/apps" "$TAP/wiretell"
  [ -x "$work/apps/Wiretell.app/Contents/MacOS/Wiretell" ] || die "Wiretell.app was not installed"
  codesign --verify --deep "$work/apps/Wiretell.app" && echo "codesign ok"
  if [ -x "$work/apps/Wiretell.app/Contents/Resources/bin/wiretell" ]; then
    [ "$(readlink "$link")" = "$work/apps/Wiretell.app/Contents/Resources/bin/wiretell" ] || die "cask did not link wiretell into $(brew --prefix)/bin"
    if xattr -r "$work/apps/Wiretell.app" | grep -q com.apple.quarantine; then
      echo "installed app is quarantined; applying the caveat command before running the CLI"
      xattr -dr com.apple.quarantine "$work/apps/Wiretell.app"
    fi
    "$link" --version
    WIRETELL_HOME="$work/cask-home" "$link" run curl -s https://example.com -o /dev/null
    WIRETELL_HOME="$work/cask-home" "$link" log | grep example.com
  fi
  brew uninstall --cask "$TAP/wiretell" 2>&1 | tee "$work/uninstall.log"
  cask_installed=""
  if [ -x "$CARGO_TARGET_DIR/universal/release/wiretell" ]; then
    grep -q '^database ' "$work/uninstall.log" || die "the uninstall script did not run before the app was removed"
    echo "uninstall script ran (with 'where' in place of 'undo')"
  fi
  [ ! -e "$link" ] && [ ! -L "$link" ] || die "cask uninstall left $link behind"
  [ ! -e "$work/apps/Wiretell.app" ] || die "cask uninstall left the app behind"
  echo "PASS: cask"
else
  echo "SKIP: cask ($APP not built)"
fi
