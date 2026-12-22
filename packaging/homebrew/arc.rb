# Packaging for ai-remote-computer. `packaging/homebrew/update.sh <version>` rewrites
# the version, URLs and checksums after a release; the tap publishes this file as
# Formula/arc.rb.
class Arc < Formula
  desc "Command line front end (`arc`) for ai-remote-computer"
  homepage "https://github.com/hongkongkiwi-ai-lab/ai-remote-computer"
  version "0.1.0"
  license all_of: ["MIT", "Apache-2.0"]

  on_macos do
    if Hardware::CPU.intel?
      url "https://github.com/hongkongkiwi-ai-lab/ai-remote-computer/releases/download/v0.1.0/arc-0.1.0-x86_64-apple-darwin.tar.gz"
      sha256 "SHA256_X86_64_APPLE_DARWIN"
    else
      url "https://github.com/hongkongkiwi-ai-lab/ai-remote-computer/releases/download/v0.1.0/arc-0.1.0-aarch64-apple-darwin.tar.gz"
      sha256 "SHA256_AARCH64_APPLE_DARWIN"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/hongkongkiwi-ai-lab/ai-remote-computer/releases/download/v0.1.0/arc-0.1.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "SHA256_X86_64_UNKNOWN_LINUX_MUSL"
    else
      url "https://github.com/hongkongkiwi-ai-lab/ai-remote-computer/releases/download/v0.1.0/arc-0.1.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "SHA256_AARCH64_UNKNOWN_LINUX_MUSL"
    end
  end

  def install
    bin.install "arc"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/arc --version")
  end
end
