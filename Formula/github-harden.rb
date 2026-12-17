class GithubHarden < Formula
  desc "Audit GitHub accounts, orgs, repos, and forks against security standards"
  homepage "https://github.com/DeiAsPie/homebrew-github-harden"
  license "AGPL-3.0-or-later"

  on_macos do
    on_arm do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.3.1/github-harden-v0.3.1-aarch64-apple-darwin.tar.gz"
      sha256 "566dba99f34a0cae9374a0dd5afbca7eb3336e8c0e4f6fd16fea13be52f224fb"
    end
    on_intel do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.3.1/github-harden-v0.3.1-x86_64-apple-darwin.tar.gz"
      sha256 "12241b476234f9d7829064cb15a0036db3b033f0103131c5f26d61ef34c353c6"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.3.1/github-harden-v0.3.1-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "4da89f82f7578ee99201c713f75da651fd8bf03023a145a3058def085d7b7b00"
    end
    on_intel do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.3.1/github-harden-v0.3.1-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "43c1cbf2ad3319fcf56808805a50db391f2e788ec00d0d1f03cdb4b96e046bc1"
    end
  end

  def install
    bin.install "github-harden"
  end

  test do
    assert_match "github-harden", shell_output("#{bin}/github-harden --help")
  end
end
