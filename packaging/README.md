# Packaging

Run from the repo root. Output goes to `dist/` (gitignored). Builds are unsigned.

| Step | Command |
|---|---|
| macOS: arm64 and x86_64 CLI archives, Wiretell.app with the universal CLI inside | `packaging/build-macos.sh <version>` |
| macOS: CLI only | `WIRETELL_SKIP_APP=1 packaging/build-macos.sh <version>` |
| Linux x86_64 and aarch64 CLI, cross-compiled with zig | `packaging/build-linux.sh <version>` |
| Write version and sha256 into the Homebrew files from `dist/SHA256SUMS` | `packaging/homebrew/update.sh <version>` |
| Install test with a local tap, removes everything afterwards | `packaging/homebrew/test-local.sh <version>` |
| Linux smoke test in Docker containers | `packaging/test-linux.sh <version> docker [claude]` |
| Linux smoke test on a remote machine | `packaging/test-linux.sh <version> ssh [claude] -- <ssh args>` |
| Measurements, rewrites `packaging/MEASUREMENTS.md` | `packaging/measure.sh` |

Use the version from `crates/tattle/Cargo.toml`.

## Install paths on launch day

From source (any macOS or Linux with current stable Rust (tested with 1.100) and a C compiler):

```sh
cargo install --locked --git https://github.com/mikamika06/wiretell wiretell
```

From a release tarball (`curl` does not set the quarantine attribute, so nothing has to be unblocked):

```sh
arch=$(uname -m)    # arm64 or x86_64; on Linux use linux-x86_64 or linux-aarch64 below
curl -LO https://github.com/mikamika06/wiretell/releases/download/v<version>/wiretell-<version>-macos-$arch.tar.gz
curl -LO https://github.com/mikamika06/wiretell/releases/download/v<version>/SHA256SUMS
shasum -a 256 --ignore-missing -c SHA256SUMS
tar -xzf wiretell-<version>-macos-$arch.tar.gz ./wiretell
```

Both need the repository to be public. Homebrew files are in `homebrew/`, for when it is.

## Building a release

`packaging/release.sh [commit]` checks the commit out into a temporary git worktree, builds the macOS and Linux archives and the app from it with the current scripts, and writes them with `SHA256SUMS` and `COMMIT` into `dist/`. Uncommitted changes are never included. The version comes from `crates/tattle/Cargo.toml` at that commit.

## Release order

1. Commit and tag `v<version>`.
2. `packaging/release.sh v<version>`
3. `packaging/test-linux.sh <version> docker claude` and `packaging/homebrew/test-local.sh <version>`
4. Upload `dist/*` to the GitHub release `v<version>`.
5. Once the repository is public: `packaging/homebrew/update.sh <version>`, then copy `homebrew/wiretell.rb` to `Formula/` and `homebrew/Casks/wiretell.rb` to `Casks/` of the tap repo `mikamika06/homebrew-tap` and push it.

## Requirements

- Rust toolchain from `rust-toolchain.toml`; missing targets are added by the scripts.
- zig; `cargo-zigbuild` is installed by `build-linux.sh` if missing.
- Xcode or Command Line Tools with Swift for the app.
- Builds on the shared Mac take the lock `~/rattle-work/tattle/.mac-build.lock`.
- Linux binaries need glibc 2.28 or newer (`WIRETELL_GLIBC` changes it).

## Homebrew test by hand

```sh
brew tap-new --no-git wiretell-local/test
brew trust wiretell-local/test
cp packaging/homebrew/wiretell.rb "$(brew --repository wiretell-local/test)/Formula/"
```

In the copy, point the macOS `url` to `file://<repo>/dist/wiretell-<version>-macos-<arch>.tar.gz` (`uname -m`) and set its `sha256` from `shasum -a 256`. Then:

```sh
brew install wiretell-local/test/wiretell
wiretell --version
wiretell run curl -s https://example.com -o /dev/null
wiretell log
brew uninstall wiretell-local/test/wiretell
brew untrust wiretell-local/test
brew untap wiretell-local/test
brew developer off
```

`brew tap-new` and `brew style` turn Homebrew developer mode on. Skip the last line if it was already on.

## Cask

`homebrew/Casks/wiretell.rb` installs `Wiretell.app` and links the CLI inside it (`Contents/Resources/bin/wiretell`) as `wiretell`. Install either the cask or the formula, not both: they provide the same command. The build is ad-hoc signed and not notarized, so the installed app is quarantined and needs `xattr -dr com.apple.quarantine <appdir>/Wiretell.app` before the app or the linked CLI will run. `test-local.sh` installs into a temporary `--appdir`, applies that command, runs the linked CLI and uninstalls. Uninstalling runs `wiretell undo` before the app is removed; the test copy of the cask runs `wiretell where` instead, so that it never touches the real certificate or settings.

## Outdated Command Line Tools

Homebrew refuses to install any formula without a bottle when the Command Line Tools are older than it requires, even one that only copies a prebuilt binary. Users in that state hit the same refusal; casks do not. On the build Mac (macOS 27.2, CLT 26.3) `test-local.sh` detects it and installs through a locally made bottle, with `HOMEBREW_NO_VERIFY_ATTESTATIONS=1` for that one command.
