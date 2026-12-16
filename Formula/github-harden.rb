class GithubHarden < Formula
  desc "Audit GitHub accounts, organisations, repositories, and forks against security standards"
  homepage "https://github.com/DeiAsPie/homebrew-github-harden"
  version "0.1.3"
  license "AGPL-3.0-or-later"

  on_macos do
    on_arm do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v#{version}/github-harden-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "fc819dd5f44a9295d5621812cd1481d297e5c557e118793d8b46131088133296"
    end
    on_intel do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v#{version}/github-harden-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "b5135a860b699738afb78405362b7b22aaf173702c857f31e1133e287a5a021d"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v#{version}/github-harden-v#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "7bf2c7fd9f11ca08f96f689fd0428d06435b47d66278615faa205b602b1699ca"
    end
    on_intel do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v#{version}/github-harden-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "d932a8811563ebe320356a6b838baf7d4035d1e31ec46e65a3d9a28e8b70fa72"
    end
  end

  def install
    bin.install "github-harden"
  end

  test do
    assert_match "github-harden", shell_output("#{bin}/github-harden --help")
  end
end
