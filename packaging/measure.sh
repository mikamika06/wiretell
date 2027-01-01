#!/usr/bin/env bash
set -euo pipefail
. "$(cd "$(dirname "$0")" && pwd)/lib.sh"

[ "$(uname -s)" = Darwin ] || die "measure.sh runs on macOS"
export WIRETELL_HOME="${WIRETELL_MEASURE_HOME:-$HOME/rattle-work/tattle-captures/measure-home}"
case "$WIRETELL_HOME" in "$HOME/.wiretell"|"$HOME/.wiretell/") die "refusing to use the default data home" ;; esac
locked python3 -I "$REPO/packaging/measure/measure.py" "$REPO" "$REPO/packaging/MEASUREMENTS.md"
