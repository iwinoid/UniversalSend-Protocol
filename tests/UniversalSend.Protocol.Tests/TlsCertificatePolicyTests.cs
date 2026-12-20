using System;
using UniversalSend.Models.Protocol;
using Xunit;

namespace UniversalSend.Protocol.Tests
{
    public class TlsCertificatePolicyTests
    {
        private static readonly DateTime Now = new DateTime(2026, 12, 20, 12, 0, 0, DateTimeKind.Utc);
        private static readonly DateTime From = Now.AddDays(-1);
        private static readonly DateTime To = Now.AddDays(1);

        [Fact]
        public void Accepts_matching_fingerprint_inside_validity_window()
        {
            Assert.True(TlsCertificatePolicy.Accept("AABBCC", "aabbcc", false, From, To, Now));
        }

        [Fact]
        public void Rejects_mismatched_fingerprint_even_when_unpinned_is_allowed()
        {
            Assert.False(TlsCertificatePolicy.Accept("AABBCC", "DDEEFF", true, From, To, Now));
        }

        [Fact]
        public void Rejects_empty_expected_fingerprint_by_default()
        {
            Assert.False(TlsCertificatePolicy.Accept(null, "AABBCC", false, From, To, Now));
            Assert.False(TlsCertificatePolicy.Accept("   ", "AABBCC", false, From, To, Now));
        }

        [Fact]
        public void Allows_empty_expected_fingerprint_only_when_unpinned_is_allowed()
        {
            Assert.True(TlsCertificatePolicy.Accept(null, "AABBCC", true, From, To, Now));
        }

        [Theory]
        [InlineData(-1)]
        [InlineData(1)]
        public void Rejects_certificate_outside_validity_window(int dayOffset)
        {
            var now = dayOffset < 0 ? From.AddSeconds(-1) : To.AddSeconds(1);
            Assert.False(TlsCertificatePolicy.Accept("AABBCC", "AABBCC", true, From, To, now));
        }

        [Fact]
        public void Rejects_missing_actual_fingerprint()
        {
            Assert.False(TlsCertificatePolicy.Accept("AABBCC", "", true, From, To, Now));
        }
    }
}
