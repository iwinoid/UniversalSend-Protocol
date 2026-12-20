using UniversalSend.Models.Protocol;
using Xunit;

namespace UniversalSend.Protocol.Tests
{
    public class VerificationFingerprintTests
    {
        [Fact]
        public void Combine_orders_fingerprints_the_same_way_on_both_devices()
        {
            const string local = "A1B2C3D4";
            const string peer = "001122FF";

            var onFirst = VerificationFingerprint.Combine(local, peer);
            var onSecond = VerificationFingerprint.Combine(peer, local);

            Assert.Equal("001122FFA1B2C3D4", onFirst);
            Assert.Equal(onFirst, onSecond);
        }

        [Fact]
        public void Combine_normalizes_case_and_whitespace()
        {
            Assert.Equal("AABBCCDDEEFF", VerificationFingerprint.Combine(" aabbcc ", "DDEEFF"));
        }

        [Theory]
        [InlineData(null, "AABB")]
        [InlineData("AABB", null)]
        [InlineData("", "AABB")]
        [InlineData("   ", "AABB")]
        public void Combine_returns_empty_when_either_fingerprint_is_missing(string local, string peer)
        {
            Assert.Equal("", VerificationFingerprint.Combine(local, peer));
        }
    }
}
