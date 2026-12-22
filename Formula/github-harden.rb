class GithubHarden < Formula
  desc "Audit GitHub accounts, orgs, repos, and forks against security standards"
  homepage "https://github.com/DeiAsPie/homebrew-github-harden"
  license "AGPL-3.0-or-later"

  on_macos do
    on_arm do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.3.4/github-harden-v0.3.4-aarch64-apple-darwin.tar.gz"
      sha256 "4f1135caed7da7f13aa08884cf5a29cde71fcf0e7d67e4bcd487e6f77225910a"
    end
    on_intel do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.3.4/github-harden-v0.3.4-x86_64-apple-darwin.tar.gz"
      sha256 "71ececd4c3361ff9af5de51fee9dc46f18b77b98d7e4189470b4df34b9c63240"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.3.4/github-harden-v0.3.4-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "ca4324041d69fa82ed6053e70d6c11935ca2742c3c58863b80b8b604b7b1dc29"
    end
    on_intel do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.3.4/github-harden-v0.3.4-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "a9001524c826e4cf795fd6edd1a7a8bee092894d9d8a00f87a6044da00752bd8"
    end
  end

  def install
    bin.install "github-harden"
  end

  test do
    assert_match "github-harden", shell_output("#{bin}/github-harden --help")
  end
end
