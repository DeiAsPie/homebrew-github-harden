class GithubHarden < Formula
  desc "Audit GitHub accounts, orgs, repos, and forks against security standards"
  homepage "https://github.com/DeiAsPie/homebrew-github-harden"
  license "AGPL-3.0-or-later"

  on_macos do
    on_arm do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.3.3/github-harden-v0.3.3-aarch64-apple-darwin.tar.gz"
      sha256 "f5a57be3e698854cc5b35132e9d6e1f1fd9432060902f2e4d60d82353eb0957a"
    end
    on_intel do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.3.3/github-harden-v0.3.3-x86_64-apple-darwin.tar.gz"
      sha256 "c4126e08ef059667f1319ab1e98e40bff395b02d7093401135813a32db46d3ad"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.3.3/github-harden-v0.3.3-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "591bcabb10244aad4cfd75c84e241f6684767c17fb10029f9ef4a34a93cfee60"
    end
    on_intel do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.3.3/github-harden-v0.3.3-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "80d9b98d19e31e273764ef5a5eef0b3a362c67427faed12625e53cdd0158d8c2"
    end
  end

  def install
    bin.install "github-harden"
  end

  test do
    assert_match "github-harden", shell_output("#{bin}/github-harden --help")
  end
end
