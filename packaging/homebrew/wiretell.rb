class Wiretell < Formula
  desc "Shows what AI apps send from your computer"
  homepage "https://github.com/mikamika06/wiretell"
  version "0.1.0"
  license "MIT"

  on_macos do
    url "https://github.com/mikamika06/wiretell/releases/download/v0.1.0/wiretell-0.1.0-macos-universal.tar.gz"
    sha256 "550fb9c6fd374c0fc8527fc5278e1eba1688e2462fc27b17a1a8df39751a5b8f"
  end

  on_linux do
    on_intel do
      url "https://github.com/mikamika06/wiretell/releases/download/v0.1.0/wiretell-0.1.0-linux-x86_64.tar.gz"
      sha256 "4c227a41b1cde7c510f040d29171f8eed7fde28b66d52f6f899883971feab098"
    end
    on_arm do
      url "https://github.com/mikamika06/wiretell/releases/download/v0.1.0/wiretell-0.1.0-linux-aarch64.tar.gz"
      sha256 "c55dd7a711d5b6d1cefa42e434107b2a1f592d5c38705c7a04df48ea41e6e526"
    end
  end

  def install
    bin.install "wiretell"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/wiretell --version")
  end
end
