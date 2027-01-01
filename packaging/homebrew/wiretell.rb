class Wiretell < Formula
  desc "Shows what AI apps send from your computer"
  homepage "https://github.com/mikamika06/wiretell"
  license "MIT"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_macos do
    on_arm do
      url "https://github.com/mikamika06/wiretell/releases/download/v0.1.0/wiretell-0.1.0-macos-arm64.tar.gz"
      sha256 "79fe9aec4e852dc2fd1065d6621522bec0e5dc05e5512c51e2bb9a986e3706a8"
    end
    on_intel do
      url "https://github.com/mikamika06/wiretell/releases/download/v0.1.0/wiretell-0.1.0-macos-x86_64.tar.gz"
      sha256 "19cc67be0f92790ae7d92c358062d14417a4b7174c7bf0e3218ba58bf0c020b8"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/mikamika06/wiretell/releases/download/v0.1.0/wiretell-0.1.0-linux-x86_64.tar.gz"
      sha256 "05b2b716646727e8d6874f60f0d04273ca6f370dc13541988511d860f44e5f53"
    end
    on_arm do
      url "https://github.com/mikamika06/wiretell/releases/download/v0.1.0/wiretell-0.1.0-linux-aarch64.tar.gz"
      sha256 "2d38009e62c4bf074bdd5fdf02cc82ee1f7cac6d91d1ce92ba8c0c3d54e17792"
    end
  end

  def install
    bin.install "wiretell"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/wiretell --version")
  end
end
