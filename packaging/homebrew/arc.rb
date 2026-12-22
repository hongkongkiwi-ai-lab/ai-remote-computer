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
      sha256 "ad00df0eee6554de4ed30f7216590d979cdd54cd33327437bb594c43ddbb7336"
    else
      url "https://github.com/hongkongkiwi-ai-lab/ai-remote-computer/releases/download/v0.1.0/arc-0.1.0-aarch64-apple-darwin.tar.gz"
      sha256 "0e7e3b90cf12571b2f1d59acb2345a0b4028bf6dc15bb9606cd576a330664816"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/hongkongkiwi-ai-lab/ai-remote-computer/releases/download/v0.1.0/arc-0.1.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "f7112a343151968c39282f1799759bd91f60496fee42125284adfd79f49cfa09"
    else
      url "https://github.com/hongkongkiwi-ai-lab/ai-remote-computer/releases/download/v0.1.0/arc-0.1.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "28af9ecccde0f94a6d57a1e1686958ae75042f0064c16e57377611ab81680705"
    end
  end

  def install
    bin.install "arc"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/arc --version")
  end
end
