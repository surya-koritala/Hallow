# typed: false
# frozen_string_literal: true

# Homebrew formula for Hallow (https://github.com/surya-koritala/Hallow).
# Tagged GitHub Releases automatically stamp the exact release version and
# SHA-256 checksums into the published `hallow.rb` release asset.
class Hallow < Formula
  desc "Ultra-fast telemetry router that cuts observability & SIEM bills up to 95%"
  homepage "https://github.com/surya-koritala/Hallow"
  version "0.22.0"
  license all_of: ["AGPL-3.0-only", :cannot_represent]

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/surya-koritala/Hallow/releases/download/v0.22.0/hallow-darwin-arm64.tar.gz"
      sha256 "SHA256_DARWIN_ARM64"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/surya-koritala/Hallow/releases/download/v0.22.0/hallow-linux-arm64.tar.gz"
      sha256 "SHA256_LINUX_ARM64"
    elsif Hardware::CPU.intel?
      url "https://github.com/surya-koritala/Hallow/releases/download/v0.22.0/hallow-linux-amd64.tar.gz"
      sha256 "SHA256_LINUX_AMD64"
    end
  end

  def install
    bin.install "hallow"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/hallow version")
  end
end
