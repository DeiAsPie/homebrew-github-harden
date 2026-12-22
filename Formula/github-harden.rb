class GithubHarden < Formula
  desc "Audit GitHub accounts, orgs, repos, and forks against security standards"
  homepage "https://github.com/DeiAsPie/homebrew-github-harden"
  license "AGPL-3.0-or-later"

  on_macos do
    on_arm do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.3.5/github-harden-v0.3.5-aarch64-apple-darwin.tar.gz"
      sha256 "a99b8fcf79ee9b3f45e0d4a3379a1f9d4b5f26a5b3edad047e561b33f54354f2"
    end
    on_intel do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.3.5/github-harden-v0.3.5-x86_64-apple-darwin.tar.gz"
      sha256 "c49084c1d18a9a10c7bceb345859dd5d0ab01f410e5bfe1ffb9649fe0bdf81f8"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.3.5/github-harden-v0.3.5-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "4cb05873ae73663e9670b0463a2ffe9860d53554da0b67a41aa6e630529add51"
    end
    on_intel do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.3.5/github-harden-v0.3.5-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "ff173eef35d4ebe5d736166d26fefebfb44a06c44046f23663722ab8a04e9c31"
    end
  end

  def install
    bin.install "github-harden"
  end

  test do
    assert_match "github-harden", shell_output("#{bin}/github-harden --help")
  end
end
