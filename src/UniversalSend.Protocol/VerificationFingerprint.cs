using System;

namespace UniversalSend.Models.Protocol
{
    public static class VerificationFingerprint
    {
        public static string Combine(string localFingerprint, string peerFingerprint)
        {
            var local = Normalize(localFingerprint);
            var peer = Normalize(peerFingerprint);
            if (local.Length == 0 || peer.Length == 0)
                return "";
            return string.CompareOrdinal(local, peer) <= 0 ? local + peer : peer + local;
        }

        private static string Normalize(string value)
        {
            return string.IsNullOrWhiteSpace(value) ? "" : value.Trim().ToUpperInvariant();
        }
    }
}
