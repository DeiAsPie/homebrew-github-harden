class GithubHarden < Formula
  desc "Audit GitHub accounts, organisations, repositories, and forks against security standards"
  homepage "https://github.com/DeiAsPie/homebrew-github-harden"
  version "0.2.0"
  license "AGPL-3.0-or-later"

  on_macos do
    on_arm do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v#{version}/github-harden-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "64d3a2d1f2e97f40738b452452e9c0b1816a929df238b8af245aa837a2b556d6"
    end
    on_intel do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v#{version}/github-harden-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "9a26cbc6c80b8240d224a20fbf29138e3f4e888e9ff40ad1f20db8c10c760ce8"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v#{version}/github-harden-v#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "9f5140c8a8569d0e7c07e178c7d7c9ebd417b73fee5585629fd3f8bbfd37d65a"
    end
    on_intel do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v#{version}/github-harden-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "6dd4e3bd49b5b97ce62bce9a3a5a4a3503aad9164374bdcbc9a8b6064cd4baa5"
    end
  end

  def install
    bin.install "github-harden"
  end

  test do
    assert_match "github-harden", shell_output("#{bin}/github-harden --help")
  end
end
