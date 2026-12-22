class GithubHarden < Formula
  desc "Audit GitHub accounts, orgs, repos, and forks against security standards"
  homepage "https://github.com/DeiAsPie/homebrew-github-harden"
  license "AGPL-3.0-or-later"

  on_macos do
    on_arm do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.4.0/github-harden-v0.4.0-aarch64-apple-darwin.tar.gz"
      sha256 "3f979387f7b56cbfe0bc8a4f942844d442051ee226aef2236650a238cd770b20"
    end
    on_intel do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.4.0/github-harden-v0.4.0-x86_64-apple-darwin.tar.gz"
      sha256 "820c3726e03a2c1cef5027e1cf13e1447c446493b262c6d6084ebaf56b4af938"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.4.0/github-harden-v0.4.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "9e955baa700d463d49d8e9a07abb659db2ec3b7eee1b013f424811038886923b"
    end
    on_intel do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.4.0/github-harden-v0.4.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "2d5c0c5e2069ff6a603a0d473dde8e96b066e59d0e2fc9dea5684ef35d4db149"
    end
  end

  def install
    bin.install "github-harden"
  end

  test do
    assert_match "github-harden", shell_output("#{bin}/github-harden --help")
  end
end
