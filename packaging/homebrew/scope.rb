# Homebrew Formula template for SCOPE (copy to therealjhay/homebrew-tap/Formula/scope.rb)
# Replace <VERSION> and <SHA256_*> with values from the GitHub Release .sha256 files.

class Scope < Formula
  desc "Local-first static security inspection CLI for Stellar and Soroban projects"
  homepage "https://github.com/therealjhay/scope"
  version "<VERSION>"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/therealjhay/scope/releases/download/v<VERSION>/scope-macos-arm64.tar.gz"
      sha256 "<SHA256_MACOS_ARM64>"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/therealjhay/scope/releases/download/v<VERSION>/scope-linux-x86_64.tar.gz"
      sha256 "<SHA256_LINUX_X86_64>"
    end
  end

  def install
    bin.install "scope"
  end

  test do
    assert_match "scope ", shell_output("#{bin}/scope version")
  end
end
