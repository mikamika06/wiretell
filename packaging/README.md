# Packaging

Run from the repo root. Output goes to `dist/` (gitignored). Builds are unsigned.

| Step | Command |
|---|---|
| macOS: universal CLI, Wiretell.app, archives | `packaging/build-macos.sh <version>` |
| macOS: CLI only | `WIRETELL_SKIP_APP=1 packaging/build-macos.sh <version>` |
| Linux x86_64 and aarch64 CLI, cross-compiled with zig | `packaging/build-linux.sh <version>` |
| Write version and sha256 into the Homebrew files from `dist/SHA256SUMS` | `packaging/homebrew/update.sh <version>` |
| Install test with a local tap, removes everything afterwards | `packaging/homebrew/test-local.sh <version>` |
| Linux smoke test in Docker containers | `packaging/test-linux.sh <version> docker [claude]` |
| Linux smoke test on a remote machine | `packaging/test-linux.sh <version> ssh [claude] -- <ssh args>` |
| Measurements, rewrites `packaging/MEASUREMENTS.md` | `packaging/measure.sh` |

Use the version from `crates/tattle/Cargo.toml`.

## Release order

1. `packaging/build-macos.sh <version>`
2. `packaging/build-linux.sh <version>`
3. `packaging/homebrew/update.sh <version>`
4. `packaging/homebrew/test-local.sh <version>` and `packaging/test-linux.sh <version> docker claude`
5. Upload `dist/*` to the GitHub release `v<version>` of `mikamika06/wiretell`; copy `homebrew/wiretell.rb` to `Formula/` and `homebrew/Casks/wiretell.rb` to `Casks/` of the tap repo.

Homebrew cannot download the release URLs while the repository is private.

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

In the copy, point the macOS `url` to `file://<repo>/dist/wiretell-<version>-macos-universal.tar.gz` and set its `sha256` from `shasum -a 256`. Then:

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

`homebrew/Casks/wiretell.rb` installs `Wiretell.app` and links the CLI inside it (`Contents/Resources/bin/wiretell`) as `wiretell`. Install either the cask or the formula, not both: they provide the same command. The build is ad-hoc signed and not notarized, so the installed app is quarantined and needs `xattr -dr com.apple.quarantine <appdir>/Wiretell.app` before the app or the linked CLI will run. `test-local.sh` installs into a temporary `--appdir`, applies that command, runs the linked CLI and uninstalls.

## Outdated Command Line Tools

Homebrew refuses to install any formula without a bottle when the Command Line Tools are older than it requires, even one that only copies a prebuilt binary. Users in that state hit the same refusal; casks do not. On the build Mac (macOS 27.2, CLT 26.3) `test-local.sh` detects it and installs through a locally made bottle, with `HOMEBREW_NO_VERIFY_ATTESTATIONS=1` for that one command.
