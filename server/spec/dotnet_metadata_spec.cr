require "./spec_helper"
require "./dotnet_pe_fixture"
require "../src/dotnet_metadata"

describe Halite::DotnetMetadata do
  it "reads the CLI metadata version string" do
    Halite::DotnetMetadata.version(DotnetPEFixture.managed("v4.0.30319"))
      .should eq "v4.0.30319"
  end

  it "returns nil for native and truncated images" do
    native = DotnetPEFixture.managed("v4.0.30319")
    DotnetPEFixture.put_u32(native, 0x98 + 96 + 14 * 8, 0_u32)
    Halite::DotnetMetadata.version(native).should be_nil
    Halite::DotnetMetadata.version(DotnetPEFixture.managed("v4.0.30319")[0, 100]).should be_nil
  end
end
