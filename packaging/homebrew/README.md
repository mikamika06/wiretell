# Homebrew: for when the repository is public

The formula and the cask download from GitHub releases, which Homebrew cannot reach while `mikamika06/wiretell` is private. They are not part of the launch-day install path; see `packaging/README.md` for that.

The app is not signed with a Developer ID and is not notarized. Uninstalling the cask runs `wiretell undo` first, which stops recorders, restores proxy settings and removes the certificate and its trust; captured data stays until `brew uninstall --zap`. An upgrade runs the same uninstall step, so the certificate has to be trusted again afterwards.
