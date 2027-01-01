cask "wiretell" do
  version "0.1.0"
  sha256 "0000000000000000000000000000000000000000000000000000000000000000"

  url "https://github.com/mikamika06/wiretell/releases/download/v0.1.0/Wiretell-0.1.0-macos.zip"
  name "Wiretell"
  desc "Menu bar app that shows what AI apps send from your computer"
  homepage "https://github.com/mikamika06/wiretell"

  depends_on macos: :sonoma

  app "Wiretell.app"

  zap trash: "~/.wiretell"

  caveats <<~EOS
    Wiretell.app is not notarized. If macOS refuses to open it, run:
      xattr -dr com.apple.quarantine "#{appdir}/Wiretell.app"
  EOS
end
