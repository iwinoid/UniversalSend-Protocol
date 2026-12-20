using System;
using System.Security.Cryptography;

namespace UniversalSend.Models.Protocol
{
    public static class ProtocolCrypto
    {
        public static string Sha256Hex(byte[] data)
        {
            if (data == null)
                throw new ArgumentNullException(nameof(data));
            using (var algorithm = SHA256.Create())
            {
                return ToHexString(algorithm.ComputeHash(data), false);
            }
        }

        /// <summary>LocalSend fingerprints are uppercase hex of SHA-256 over DER bytes.</summary>
        public static string CertificateFingerprint(byte[] certificateDer)
        {
            if (certificateDer == null)
                throw new ArgumentNullException(nameof(certificateDer));
            return Sha256Hex(certificateDer).ToUpperInvariant();
        }

        public static string CreateRandomToken(int byteLength = 16)
        {
            if (byteLength <= 0)
                throw new ArgumentOutOfRangeException(nameof(byteLength));
            var data = new byte[byteLength];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(data);
            }
            return ToHexString(data, false);
        }

        public static string ToHexString(byte[] bytes, bool upper)
        {
            if (bytes == null)
                throw new ArgumentNullException(nameof(bytes));
            var chars = new char[bytes.Length * 2];
            const string lower = "0123456789abcdef";
            const string upperChars = "0123456789ABCDEF";
            var alphabet = upper ? upperChars : lower;
            for (var i = 0; i < bytes.Length; i++)
            {
                chars[i * 2] = alphabet[bytes[i] >> 4];
                chars[i * 2 + 1] = alphabet[bytes[i] & 0x0f];
            }
            return new string(chars);
        }
    }
}
