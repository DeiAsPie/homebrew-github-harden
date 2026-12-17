class GithubHarden < Formula
  desc "Audit GitHub accounts, orgs, repos, and forks against security standards"
  homepage "https://github.com/DeiAsPie/homebrew-github-harden"
  license "AGPL-3.0-or-later"

  on_macos do
    on_arm do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.3.0/github-harden-v0.3.0-aarch64-apple-darwin.tar.gz"
      sha256 "3409319c7e1ae5979c630a1b146d3a2e9820259e55598353afd68401464ca083"
    end
    on_intel do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.3.0/github-harden-v0.3.0-x86_64-apple-darwin.tar.gz"
      sha256 "39912d847e0d6b2eb0be7da97b33d99b2fe730fe04cbc77b7da2e9a509af2b9d"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.3.0/github-harden-v0.3.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "543126a710b95b67a27d95942ce98fc4960e0a9c767f29d3609dacdd0f38888a"
    end
    on_intel do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.3.0/github-harden-v0.3.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "f82e1f16bd472d6a5b8ffad8701761df3f06fdcca4323ae85b09c572b5de7ffc"
    end
  end

  def install
    bin.install "github-harden"
  end

  test do
    assert_match "github-harden", shell_output("#{bin}/github-harden --help")
  end
end
