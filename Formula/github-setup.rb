class GithubSetup < Formula
  desc "Audit GitHub accounts, organisations, repositories, and forks against security standards"
  homepage "https://github.com/DeiAsPie/homebrew-tame-github-flow"
  version "0.1.0"
  license "AGPL-3.0-or-later"

  on_macos do
    on_arm do
      url "https://github.com/DeiAsPie/homebrew-tame-github-flow/releases/download/v#{version}/github-setup-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
    on_intel do
      url "https://github.com/DeiAsPie/homebrew-tame-github-flow/releases/download/v#{version}/github-setup-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/DeiAsPie/homebrew-tame-github-flow/releases/download/v#{version}/github-setup-v#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
    on_intel do
      url "https://github.com/DeiAsPie/homebrew-tame-github-flow/releases/download/v#{version}/github-setup-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  def install
    bin.install "github-setup"
  end

  test do
    assert_match "github-setup", shell_output("#{bin}/github-setup --help")
  end
end
