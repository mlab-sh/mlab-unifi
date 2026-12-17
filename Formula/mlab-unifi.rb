class MlabUnifi < Formula
  desc "CLI over the UniFi APIs, for passive network security work"
  homepage "https://github.com/mlab-sh/mlab-unifi"
  version "1.0.2"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/mlab-sh/mlab-unifi/releases/download/v#{version}/mlab-unifi-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "32afc3a3786d3e113b5f2d9eec98b172397ca59159e092a3baa376ed779f741f"
    else
      url "https://github.com/mlab-sh/mlab-unifi/releases/download/v#{version}/mlab-unifi-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "edabf072cc3a169b40c522415b70c1bcd1bf8672edddcd4a8850c04ae76a1121"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/mlab-sh/mlab-unifi/releases/download/v#{version}/mlab-unifi-#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "6d0a277ecf0a63279cb63eabec42e4030b36ec8513e561462389ae1188cf2115"
    elsif Hardware::CPU.arm?
      url "https://github.com/mlab-sh/mlab-unifi/releases/download/v#{version}/mlab-unifi-#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "53e0caf10755b586d821c7712728feedf5d089e902031251b34cf36f5ab315e2"
    end
  end

  def install
    bin.install "mlab-unifi"
  end

  test do
    assert_match "mlab-unifi", shell_output("#{bin}/mlab-unifi --version")
  end
end
