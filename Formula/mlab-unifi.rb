class MlabUnifi < Formula
  desc "CLI over the UniFi APIs, for passive network security work"
  homepage "https://github.com/mlab-sh/mlab-unifi"
  version "1.0.1"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/mlab-sh/mlab-unifi/releases/download/v#{version}/mlab-unifi-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "6348f3a64358797074fdac79a7524e3790c4b4f0062afd1f9b6c479f43e97852"
    else
      url "https://github.com/mlab-sh/mlab-unifi/releases/download/v#{version}/mlab-unifi-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "6fddd9d2851e8e3b3f2b1ec279cbf8d9374abe9562d9f8840fa3bafa078ff51c"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/mlab-sh/mlab-unifi/releases/download/v#{version}/mlab-unifi-#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "35d2bea9a157ecb0ca0744c6c30203e7d861e266a2928a3df1c3fb59395d1321"
    elsif Hardware::CPU.arm?
      url "https://github.com/mlab-sh/mlab-unifi/releases/download/v#{version}/mlab-unifi-#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "0e7b265f64c22e934598c4008b04edf36f4fa7e78fc802b6bc403e05a9aafbfe"
    end
  end

  def install
    bin.install "mlab-unifi"
  end

  test do
    assert_match "mlab-unifi", shell_output("#{bin}/mlab-unifi --version")
  end
end
