#!/usr/bin/env bash
set -euo pipefail
. "$(cd "$(dirname "$0")" && pwd)/lib.sh"

ROOT="$REPO"
COMMIT="${1:-HEAD}"
sha="$(git -C "$ROOT" rev-parse --verify "$COMMIT^{commit}")" || die "unknown commit $COMMIT"
version="$(git -C "$ROOT" show "$sha:crates/tattle/Cargo.toml" | sed -n 's/^version *= *"\(.*\)"/\1/p' | head -1)"
[ -n "$version" ] || die "no version in crates/tattle/Cargo.toml at $sha"

work="$(mktemp -d)"
cleanup() {
  git -C "$ROOT" worktree remove --force "$work/src" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
git -C "$ROOT" worktree add --quiet --detach "$work/src" "$sha"

if [ -n "$(git -C "$ROOT" status --porcelain)" ]; then
  echo "note: uncommitted changes in $ROOT are not part of this build"
fi
echo "building wiretell $version from $sha"

out="$ROOT/dist"
mkdir -p "$out"
rm -f "$out"/*.tar.gz "$out"/*.zip "$out/SHA256SUMS" "$out/COMMIT"

export WIRETELL_SRC="$work/src" WIRETELL_DIST="$out" WIRETELL_TARGET="$ROOT/target/release-tree"
bash "$ROOT/packaging/build-macos.sh" "$version"
bash "$ROOT/packaging/build-linux.sh" "$version"
echo "$sha" > "$out/COMMIT"

( cd "$out" && shasum -a 256 -c SHA256SUMS )
echo "release files for $version ($sha) are in $out"
