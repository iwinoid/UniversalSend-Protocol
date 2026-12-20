using System;

namespace UniversalSend.Models.Protocol
{
    public static class TlsCertificatePolicy
    {
        public static bool Accept(string expectedFingerprint, string actualFingerprint, bool allowUnpinned,
            DateTime validFromUtc, DateTime validToUtc, DateTime nowUtc)
        {
            if (nowUtc < validFromUtc || nowUtc > validToUtc)
                return false;
            var expected = (expectedFingerprint ?? "").Trim();
            if (expected.Length == 0)
                return allowUnpinned;
            if (string.IsNullOrWhiteSpace(actualFingerprint))
                return false;
            return string.Equals(actualFingerprint.Trim(), expected, StringComparison.OrdinalIgnoreCase);
        }
    }
}
