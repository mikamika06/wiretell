REPO="${WIRETELL_SRC:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
DIST="${WIRETELL_DIST:-$REPO/dist}"
LOCK="${TATTLE_BUILD_LOCK:-$HOME/rattle-work/tattle/.mac-build.lock}"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$REPO/rust-toolchain.toml")"
export CARGO_TARGET_DIR="${WIRETELL_TARGET:-$REPO/target}"

die() { echo "error: $*" >&2; exit 1; }

locked() {
  if [ -d "$(dirname "$LOCK")" ] && command -v flock >/dev/null; then
    flock "$LOCK" "$@"
  else
    "$@"
  fi
}

need_target() {
  rustup target list --installed --toolchain "$TOOLCHAIN" | grep -qx "$1" || rustup target add --toolchain "$TOOLCHAIN" "$1"
}

sha_sums() {
  ( cd "$DIST" && find . -maxdepth 1 \( -name '*.tar.gz' -o -name '*.zip' \) | sed 's|^\./||' | LC_ALL=C sort | xargs shasum -a 256 > SHA256SUMS )
}

pack_cli() {
  local bin="$1" out="$2" stage f
  stage="$(mktemp -d)"
  cp "$bin" "$stage/wiretell"
  chmod 755 "$stage/wiretell"
  for f in README.md LICENSE; do
    if [ -f "$REPO/$f" ]; then cp "$REPO/$f" "$stage/"; fi
  done
  COPYFILE_DISABLE=1 tar -C "$stage" -czf "$out" .
  rm -rf "$stage"
}
