class GithubHarden < Formula
  desc "Audit GitHub accounts, orgs, repos, and forks against security standards"
  homepage "https://github.com/DeiAsPie/homebrew-github-harden"
  license "AGPL-3.0-or-later"

  on_macos do
    on_arm do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.2.2/github-harden-v0.2.2-aarch64-apple-darwin.tar.gz"
      sha256 "d37cd2d69fe38f4c906829ef9ae75b1fe2d00d781d83bdca40b32d70e18ba124"
    end
    on_intel do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.2.2/github-harden-v0.2.2-x86_64-apple-darwin.tar.gz"
      sha256 "7856036eaa3af1649ffb5a346273a1c485ed95625d04e26defd44bcee394ff7a"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.2.2/github-harden-v0.2.2-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "9f32ca8fce0cda9ae5a0460a455a9086b55a4e8b254f97af2dccc31bb5200fbf"
    end
    on_intel do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.2.2/github-harden-v0.2.2-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "f2240e7b4b57103870f37b29b9682c001558649df7819f6e9c973bbad19090c8"
    end
  end

  def install
    bin.install "github-harden"
  end

  test do
    assert_match "github-harden", shell_output("#{bin}/github-harden --help")
  end
end
