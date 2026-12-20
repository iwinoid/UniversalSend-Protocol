using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace UniversalSend.Models.Protocol
{
    /// <summary>Object identifiers used by the LocalSend device identity certificate and its PFX bundle.</summary>
    internal static class TlsOids
    {
        public const string RsaEncryption = "1.2.840.113549.1.1.1";
        public const string Sha256WithRsaEncryption = "1.2.840.113549.1.1.11";
        public const string CommonName = "2.5.4.3";
        public const string BasicConstraints = "2.5.29.19";
        public const string KeyUsage = "2.5.29.15";
        public const string ExtendedKeyUsage = "2.5.29.37";
        public const string ServerAuth = "1.3.6.1.5.5.7.3.1";
        public const string ClientAuth = "1.3.6.1.5.5.7.3.2";
        public const string Sha1 = "1.3.14.3.2.26";
        public const string Pkcs7Data = "1.2.840.113549.1.7.1";
        public const string Pkcs7EncryptedData = "1.2.840.113549.1.7.6";
        public const string PbeWithShaAnd3KeyTripleDesCbc = "1.2.840.113549.1.12.1.3";
        public const string CertBag = "1.2.840.113549.1.12.10.1.3";
        public const string Pkcs8ShroudedKeyBag = "1.2.840.113549.1.12.10.1.2";
        public const string X509Certificate = "1.2.840.113549.1.9.22.1";
        public const string LocalKeyId = "1.2.840.113549.1.9.21";
    }

    /// <summary>
    /// Minimal DER encoder for the small ASN.1 structures in this folder. It deliberately supports
    /// only the tags and forms used here; it is not a general-purpose ASN.1 library.
    /// </summary>
    internal static class DerEncoding
    {
        public const byte BooleanTrue = 0xFF;

        public static byte[] Sequence(params byte[][] parts)
        {
            return Tlv(0x30, parts);
        }

        public static byte[] Set(params byte[][] parts)
        {
            return Tlv(0x31, parts);
        }

        public static byte[] Tlv(byte tag, params byte[][] parts)
        {
            var contentLength = 0;
            if (parts != null)
            {
                foreach (var part in parts)
                {
                    if (part != null)
                        contentLength += part.Length;
                }
            }

            var lengthBytes = EncodeLength(contentLength);
            var encoded = new byte[1 + lengthBytes.Length + contentLength];
            encoded[0] = tag;
            Buffer.BlockCopy(lengthBytes, 0, encoded, 1, lengthBytes.Length);

            var offset = 1 + lengthBytes.Length;
            if (parts != null)
            {
                foreach (var part in parts)
                {
                    if (part == null || part.Length == 0)
                        continue;
                    Buffer.BlockCopy(part, 0, encoded, offset, part.Length);
                    offset += part.Length;
                }
            }

            return encoded;
        }

        public static byte[] ContextExplicit(int number, byte[] value)
        {
            if (number < 0 || number > 30)
                throw new ArgumentOutOfRangeException(nameof(number));
            return Tlv((byte)(0xA0 | number), value);
        }

        public static byte[] ContextPrimitive(int number, byte[] value)
        {
            if (number < 0 || number > 30)
                throw new ArgumentOutOfRangeException(nameof(number));
            return Tlv((byte)(0x80 | number), value);
        }

        public static byte[] Boolean(bool value)
        {
            return Tlv(0x01, new byte[] { value ? BooleanTrue : (byte)0x00 });
        }

        public static byte[] Null()
        {
            return new byte[] { 0x05, 0x00 };
        }

        public static byte[] OctetString(byte[] value)
        {
            if (value == null)
                throw new ArgumentNullException(nameof(value));
            return Tlv(0x04, value);
        }

        public static byte[] BitString(byte[] value, int unusedBits)
        {
            if (value == null)
                throw new ArgumentNullException(nameof(value));
            if (unusedBits < 0 || unusedBits > 7)
                throw new ArgumentOutOfRangeException(nameof(unusedBits));

            var content = new byte[value.Length + 1];
            content[0] = (byte)unusedBits;
            Buffer.BlockCopy(value, 0, content, 1, value.Length);
            return Tlv(0x03, content);
        }

        public static byte[] Utf8String(string value)
        {
            if (value == null)
                throw new ArgumentNullException(nameof(value));
            return Tlv(0x0C, Encoding.UTF8.GetBytes(value));
        }

        public static byte[] ObjectIdentifier(string oid)
        {
            if (string.IsNullOrEmpty(oid))
                throw new ArgumentException("An object identifier is required.", nameof(oid));

            var arcs = oid.Split('.');
            if (arcs.Length < 2)
                throw new ArgumentException("An object identifier needs at least two arcs.", nameof(oid));

            var content = new List<byte>(8);
            var first = ParseArc(arcs[0]) * 40 + ParseArc(arcs[1]);
            WriteArc(content, first);
            for (var i = 2; i < arcs.Length; i++)
                WriteArc(content, ParseArc(arcs[i]));

            return Tlv(0x06, content.ToArray());
        }

        /// <summary>Encodes a non-negative big-endian magnitude as a DER INTEGER, adding a sign byte when needed.</summary>
        public static byte[] PositiveInteger(byte[] unsignedBigEndian)
        {
            if (unsignedBigEndian == null)
                throw new ArgumentNullException(nameof(unsignedBigEndian));

            var firstNonZero = 0;
            while (firstNonZero < unsignedBigEndian.Length && unsignedBigEndian[firstNonZero] == 0)
                firstNonZero++;

            if (firstNonZero == unsignedBigEndian.Length)
                return Tlv(0x02, new byte[] { 0x00 });

            var significantLength = unsignedBigEndian.Length - firstNonZero;
            var needsSignByte = (unsignedBigEndian[firstNonZero] & 0x80) != 0;
            var content = new byte[significantLength + (needsSignByte ? 1 : 0)];
            Buffer.BlockCopy(
                unsignedBigEndian,
                firstNonZero,
                content,
                needsSignByte ? 1 : 0,
                significantLength);
            return Tlv(0x02, content);
        }

        public static byte[] NonNegativeInteger(int value)
        {
            if (value < 0)
                throw new ArgumentOutOfRangeException(nameof(value));

            return PositiveInteger(new[]
            {
                (byte)(value >> 24),
                (byte)(value >> 16),
                (byte)(value >> 8),
                (byte)value,
            });
        }

        /// <summary>Encodes UTCTime through 2049 and GeneralizedTime from 2050, as required by RFC 5280.</summary>
        public static byte[] Time(DateTimeOffset value)
        {
            var utc = value.ToUniversalTime();
            if (utc.Year >= 1950 && utc.Year < 2050)
            {
                var text = utc.ToString("yyMMddHHmmss'Z'", CultureInfo.InvariantCulture);
                return Tlv(0x17, Encoding.UTF8.GetBytes(text));
            }

            var generalized = utc.ToString("yyyyMMddHHmmss'Z'", CultureInfo.InvariantCulture);
            return Tlv(0x18, Encoding.UTF8.GetBytes(generalized));
        }

        private static long ParseArc(string value)
        {
            long parsed;
            if (!long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out parsed) || parsed < 0)
                throw new ArgumentException("Invalid object identifier arc: " + value);
            return parsed;
        }

        private static void WriteArc(List<byte> target, long value)
        {
            var buffer = new byte[10];
            var count = 0;
            do
            {
                buffer[count++] = (byte)(value & 0x7F);
                value >>= 7;
            }
            while (value > 0);

            for (var i = count - 1; i >= 0; i--)
                target.Add((byte)(buffer[i] | (i > 0 ? 0x80 : 0x00)));
        }

        private static byte[] EncodeLength(int length)
        {
            if (length < 0x80)
                return new[] { (byte)length };
            if (length <= 0xFF)
                return new[] { (byte)0x81, (byte)length };
            if (length <= 0xFFFF)
                return new[] { (byte)0x82, (byte)(length >> 8), (byte)length };
            if (length <= 0xFFFFFF)
                return new[] { (byte)0x83, (byte)(length >> 16), (byte)(length >> 8), (byte)length };

            return new[]
            {
                (byte)0x84,
                (byte)(length >> 24),
                (byte)(length >> 16),
                (byte)(length >> 8),
                (byte)length,
            };
        }
    }
}
