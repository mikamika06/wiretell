#!/usr/bin/env bash
set -euo pipefail

TARBALL="$1"
WITH_CLAUDE="${2:-}"
export DEBIAN_FRONTEND=noninteractive

if ! command -v curl >/dev/null || ! command -v xz >/dev/null || [ ! -f /etc/ssl/certs/ca-certificates.crt ]; then
  apt-get update -qq >/dev/null
  apt-get install -y -qq curl ca-certificates xz-utils >/dev/null 2>&1
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin" "$work/project"
tar -C "$work/bin" -xzf "$TARBALL"
export PATH="$work/bin:$PATH"
export WIRETELL_HOME="$work/home"
cd "$work/project"

uname -sm
wiretell --version
wiretell run curl -s https://example.com -o /dev/null
log="$(wiretell log)"
echo "$log"
echo "$log" | grep -q 'example.com' || { echo "FAIL: example.com not in wiretell log" >&2; exit 1; }
flow="$(echo "$log" | grep 'example.com' | head -1 | grep -oE '[0-9]+' | head -1)"
wiretell show "$flow" --response | grep -qi 'Example Domain' || { echo "FAIL: response body not decoded" >&2; exit 1; }
echo "PASS: curl flow recorded and decoded"

if [ "$WITH_CLAUDE" = "claude" ]; then
  case "$(uname -m)" in x86_64) narch=x64 ;; *) narch=arm64 ;; esac
  node_version="$(curl -fsSL https://nodejs.org/dist/latest-v22.x/SHASUMS256.txt | grep -oE 'node-v[0-9.]+' | head -1)"
  mkdir "$work/node"
  curl -fsSL "https://nodejs.org/dist/latest-v22.x/$node_version-linux-$narch.tar.xz" | tar -C "$work/node" --strip-components=1 -xJf -
  export PATH="$work/node/bin:$PATH"
  export HOME="$work/claude-home"
  mkdir "$HOME"
  npm i -g --silent @anthropic-ai/claude-code >/dev/null
  claude --version
  timeout 60 wiretell run claude -p hi </dev/null || true
  if ! wiretell log --last | grep -q '/v1/messages'; then
    echo "no model request without credentials; retrying with a dummy invalid key"
    ANTHROPIC_API_KEY=wiretell-smoke-invalid-key timeout 90 wiretell run claude -p hi </dev/null || true
  fi
  wiretell log --last
  wiretell log --last | grep -q 'api.anthropic.com' || { echo "FAIL: no api.anthropic.com flow" >&2; exit 1; }
  echo "PASS: claude requests recorded"
fi
