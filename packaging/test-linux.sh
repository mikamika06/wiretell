#!/usr/bin/env bash
set -euo pipefail
. "$(cd "$(dirname "$0")" && pwd)/lib.sh"

VERSION="${1:-}"
MODE="${2:-}"
[ -n "$VERSION" ] && { [ "$MODE" = docker ] || [ "$MODE" = ssh ]; } || die "usage: packaging/test-linux.sh <version> docker [claude] | ssh [claude] -- <ssh args...>"
shift 2
CLAUDE=""
if [ "${1:-}" = claude ]; then CLAUDE=claude; shift; fi

if [ "$MODE" = docker ]; then
  for pair in aarch64:arm64 x86_64:amd64; do
    arch="${pair%%:*}"
    echo "== docker linux/${pair##*:}"
    docker run --rm --platform "linux/${pair##*:}" \
      -v "$DIST:/dist:ro" -v "$REPO/packaging/linux-smoke.sh:/smoke.sh:ro" \
      ubuntu:24.04 bash /smoke.sh "/dist/wiretell-$VERSION-linux-$arch.tar.gz" "$CLAUDE"
  done
else
  [ "${1:-}" = -- ] && shift
  [ "$#" -gt 0 ] || die "ssh mode needs ssh arguments"
  arch="$(ssh "$@" uname -m)"
  tar -C "$REPO" -cf - "dist/wiretell-$VERSION-linux-$arch.tar.gz" packaging/linux-smoke.sh |
    ssh "$@" "rm -rf /tmp/wiretell-smoke && mkdir /tmp/wiretell-smoke && tar -C /tmp/wiretell-smoke -xf - && bash /tmp/wiretell-smoke/packaging/linux-smoke.sh /tmp/wiretell-smoke/dist/wiretell-$VERSION-linux-$arch.tar.gz $CLAUDE; rc=\$?; rm -rf /tmp/wiretell-smoke; exit \$rc"
fi
