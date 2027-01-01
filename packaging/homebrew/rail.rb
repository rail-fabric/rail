# SPDX-FileCopyrightText: 2026 Rail Contributors
# SPDX-License-Identifier: Apache-2.0
class Rail < Formula
  desc "Deterministic clearing fabric CLI and MCP gateway for AI agents"
  homepage "https://github.com/rail-fabric/rail"
  version "0.4.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/rail-fabric/rail/releases/download/v0.4.0/rail_0.4.0_darwin_arm64.tar.gz"
      sha256 "REPLACE_WITH_RELEASE_SHA256"
    else
      url "https://github.com/rail-fabric/rail/releases/download/v0.4.0/rail_0.4.0_darwin_amd64.tar.gz"
      sha256 "REPLACE_WITH_RELEASE_SHA256"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/rail-fabric/rail/releases/download/v0.4.0/rail_0.4.0_linux_arm64.tar.gz"
      sha256 "REPLACE_WITH_RELEASE_SHA256"
    else
      url "https://github.com/rail-fabric/rail/releases/download/v0.4.0/rail_0.4.0_linux_amd64.tar.gz"
      sha256 "REPLACE_WITH_RELEASE_SHA256"
    end
  end

  def install
    bin.install "rail"
  end

  test do
    assert_match "0.4.0", shell_output("#{bin}/rail version")
  end
end
