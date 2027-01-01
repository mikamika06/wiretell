class Wiretell < Formula
  desc "Shows what AI apps send from your computer"
  homepage "https://github.com/mikamika06/wiretell"
  version "0.1.0"
  license "MIT"

  on_macos do
    url "https://github.com/mikamika06/wiretell/releases/download/v0.1.0/wiretell-0.1.0-macos-universal.tar.gz"
    sha256 "2a610db0a346b4b9c6b6145c95b07aab7609445a6ba4ee19d93f0f0fe2d2036e"
  end

  on_linux do
    on_intel do
      url "https://github.com/mikamika06/wiretell/releases/download/v0.1.0/wiretell-0.1.0-linux-x86_64.tar.gz"
      sha256 "ade0eb150194320d062aa64ba3f588bab7adfb0de28292691eab9e4c5460c5d2"
    end
    on_arm do
      url "https://github.com/mikamika06/wiretell/releases/download/v0.1.0/wiretell-0.1.0-linux-aarch64.tar.gz"
      sha256 "9f156d2e83723fc4029bf5aa8e8c58d22606f6a00c0e8e849b6ede2b9b23c613"
    end
  end

  def install
    bin.install "wiretell"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/wiretell --version")
  end
end
