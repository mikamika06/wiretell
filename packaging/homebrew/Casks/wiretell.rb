cask "wiretell" do
  version "0.1.0"
  sha256 "9154a843dc6f5faaf9e2444db0f021892a151c3f1d67d39681dba1ee8a4304c1"

  url "https://github.com/mikamika06/wiretell/releases/download/v#{version}/Wiretell-#{version}-macos.zip"
  name "Wiretell"
  desc "Menu bar app that shows what AI apps send from your computer"
  homepage "https://github.com/mikamika06/wiretell"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on macos: :sonoma

  app "Wiretell.app"
  binary "#{appdir}/Wiretell.app/Contents/Resources/bin/wiretell"

  postflight_steps do
    run "/usr/bin/xattr", args: ["-dr", "com.apple.quarantine", "{{appdir}}/Wiretell.app"]
  end

  uninstall quit:   "dev.wiretell.app",
            script: {
              executable:   "#{appdir}/Wiretell.app/Contents/Resources/bin/wiretell",
              args:         ["undo"],
              must_succeed: false,
            }

  zap trash: "~/.wiretell"

  caveats <<~EOS
    The cask provides the `wiretell` command; do not install the wiretell formula as well.
  EOS
end
