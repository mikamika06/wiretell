class Wiretell < Formula
  desc "Shows what AI apps send from your computer"
  homepage "https://github.com/mikamika06/wiretell"
  version "0.1.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/mikamika06/wiretell/releases/download/v0.1.0/wiretell-0.1.0-macos-universal.tar.gz"
      sha256 "8f491dc582dcab3c7aeb2f4e11db4e31e7b2866549a344a3a7c3017341420b6b"
    end
    on_intel do
      url "https://github.com/mikamika06/wiretell/releases/download/v0.1.0/wiretell-0.1.0-macos-universal.tar.gz"
      sha256 "8f491dc582dcab3c7aeb2f4e11db4e31e7b2866549a344a3a7c3017341420b6b"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/mikamika06/wiretell/releases/download/v0.1.0/wiretell-0.1.0-linux-x86_64.tar.gz"
      sha256 "78311fd574ada1efbecae8961e5ebca5e10e2a423d87d66f51ad882728b528e9"
    end
    on_arm do
      url "https://github.com/mikamika06/wiretell/releases/download/v0.1.0/wiretell-0.1.0-linux-aarch64.tar.gz"
      sha256 "b851c0897882571e0c76f0043fa1bf96901677b26e97eb5ff2bdf50604af4957"
    end
  end

  def install
    bin.install "wiretell"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/wiretell --version")
  end
end
