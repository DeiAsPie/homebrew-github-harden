class GithubHarden < Formula
  desc "Audit GitHub accounts, orgs, repos, and forks against security standards"
  homepage "https://github.com/DeiAsPie/homebrew-github-harden"
  license "AGPL-3.0-or-later"

  on_macos do
    on_arm do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.2.1/github-harden-v0.2.1-aarch64-apple-darwin.tar.gz"
      sha256 "9bd2a18606c1d4a3e0bd04e2db9cfdc28be51b1d792e659c13149fd0482e8e1b"
    end
    on_intel do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.2.1/github-harden-v0.2.1-x86_64-apple-darwin.tar.gz"
      sha256 "6d428f2cae43f95b3da357fedf662cdb52929d174fc7dbfe4007877dfe4cca06"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.2.1/github-harden-v0.2.1-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "d76e0d3d308afc2b8d342ca15d0d9c7e5e69d94287a9255e6d7c24f22f91b215"
    end
    on_intel do
      url "https://github.com/DeiAsPie/homebrew-github-harden/releases/download/v0.2.1/github-harden-v0.2.1-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "2384eb48aad9813835246d6f8fa05f4a10fa5601c99c5c5a5038151cae07bef5"
    end
  end

  def install
    bin.install "github-harden"
  end

  test do
    assert_match "github-harden", shell_output("#{bin}/github-harden --help")
  end
end
