class GithubHarden < Formula
  desc "Audit GitHub accounts, organisations, repositories, and forks against security standards"
  homepage "https://github.com/DeiAsPie/homebrew-github-harden"
  version "0.1.2"
  license "AGPL-3.0-or-later"

  on_macos do
    on_arm do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v#{version}/github-harden-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "183684586271c2bd2d4b84c69ad61dc8f7795dcbf56bf88fd356e8f9ebddc3d3"
    end
    on_intel do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v#{version}/github-harden-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "4053c212d77d83f78b75c176ed4d29dce528fea2498f76dc9886151599bbe814"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v#{version}/github-harden-v#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "5dfb7011bb109b8c2087e3e31034b380f88e5f79fc49a5537312c1447a27e2f7"
    end
    on_intel do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v#{version}/github-harden-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "93e5f3639c71819c269a45223cbadae1fbfcb8ed016e888e57209950a76089f6"
    end
  end

  def install
    bin.install "github-harden"
  end

  test do
    assert_match "github-harden", shell_output("#{bin}/github-harden --help")
  end
end
