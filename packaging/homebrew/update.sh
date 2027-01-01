#!/usr/bin/env bash
set -euo pipefail
. "$(cd "$(dirname "$0")/.." && pwd)/lib.sh"

VERSION="${1:-}"
[ -n "$VERSION" ] || die "usage: packaging/homebrew/update.sh <version>"

python3 -I - "$REPO/packaging/homebrew" "$DIST/SHA256SUMS" "$VERSION" <<'PY'
import pathlib, re, sys

brew, sums_path, version = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3]
sums = {}
for line in sums_path.read_text().splitlines():
    digest, name = line.split()
    sums[name] = digest


def update(filename, required):
    path = brew / filename
    out = []
    asset = None
    pending = None

    def fill(i, name):
        if name in sums:
            out[i] = re.sub(r'"[^"]*"', f'"{sums[name]}"', out[i])
        elif required:
            sys.exit(f"{name} is missing from SHA256SUMS")
        else:
            print(f"{filename}: {name} not built, sha256 left unchanged")

    for line in path.read_text().splitlines():
        line = re.sub(r'^(\s*version )"[^"]*"', rf'\g<1>"{version}"', line)
        url = re.match(r'^(\s*url ".*/releases/download/)v[^/]+/(wiretell|Wiretell)-[0-9][^-]*(?:-[0-9A-Za-z.]+)??-((?:macos|linux)[^"]*)"', line)
        out.append(line)
        if url:
            asset = f"{url[2]}-{version}-{url[3]}"
            out[-1] = f'{url[1]}v{version}/{asset}"'
            if pending is not None:
                fill(pending, asset)
                pending = None
        elif re.match(r'^\s*sha256 "', line):
            if asset:
                fill(len(out) - 1, asset)
            else:
                pending = len(out) - 1
    path.write_text("\n".join(out) + "\n")
    print(f"updated {filename}")


update("wiretell.rb", True)
update("Casks/wiretell.rb", False)
PY
