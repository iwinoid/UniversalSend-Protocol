using UniversalSend.Models.Protocol;

namespace UniversalSend.Protocol.Tests;

public class ProtocolVersionTests
{
    [Fact]
    public void Advertised_version_is_stable_2_2()
    {
        Assert.Equal("2.2", ProtocolConstants.Version);
    }

    [Fact]
    public void Defaults_match_protocol_document()
    {
        Assert.Equal(53317, ProtocolConstants.DefaultPort);
        Assert.Equal("224.0.0.167", ProtocolConstants.MulticastAddress);
        Assert.Equal(53317, ProtocolConstants.MulticastPort);
        Assert.Equal("/api/localsend/v2/", ProtocolConstants.ApiPrefix);
    }
}
