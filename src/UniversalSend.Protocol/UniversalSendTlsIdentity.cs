using System;
using System.Security.Cryptography;

namespace UniversalSend.Models.Protocol
{
    /// <summary>
    /// A self-signed RSA-2048 LocalSend device identity: an X.509 v3 certificate, its SHA-256 fingerprint,
    /// and a fixed-password PKCS#12 bundle containing the matching private key.
    /// </summary>
    /// <remarks>
    /// The certificate is a leaf certificate meant to be pinned by <see cref="Fingerprint"/>; it is not a
    /// publicly trusted CA certificate. Generation is pure C# and uses only crypto primitives available in
    /// the legacy UWP 10.0.15063 / .NET Native 1.7 profile.
    /// </remarks>
    public sealed class UniversalSendTlsIdentity
    {
        /// <summary>
        /// Fixed, non-secret password protecting <see cref="Pfx"/>. It is shared with Windows/WinRT PFX
        /// import APIs, which require a password string; it is not a secret and does not make the key
        /// inaccessible to anyone who has the PFX bytes and this source code.
        /// </summary>
        public const string PfxPassword = "LocalSend-Device-Identity-v1";

        private const int RsaKeySizeBits = 2048;
        private const int SerialNumberSize = 16;
        private const int MaximumSerialNumberSize = 20;
        private const int DefaultValidityDaysBefore = 1;
        private const int DefaultValidityYearsAfter = 10;

        private UniversalSendTlsIdentity(byte[] certificateDer, byte[] pfx)
        {
            CertificateDer = certificateDer;
            Pfx = pfx;
            Fingerprint = ProtocolCrypto.CertificateFingerprint(certificateDer);
        }

        /// <summary>X.509 certificate in DER form. SHA-256 of these bytes is <see cref="Fingerprint"/>.</summary>
        public byte[] CertificateDer { get; }

        /// <summary>
        /// PKCS#12 (PFX) bytes containing the certificate and its RSA private key, packed with the fixed
        /// non-secret <see cref="PfxPassword"/>; file access, not that password, protects the key.
        /// The PFX uses legacy PKCS#12 TripleDES/SHA-1 protection because Windows 10 15063 cannot import
        /// AES256-SHA256 PFX files; the certificate signature itself is SHA-256 with RSA.
        /// </summary>
        public byte[] Pfx { get; }

        /// <summary>Uppercase hexadecimal SHA-256 of <see cref="CertificateDer"/> (64 characters).</summary>
        public string Fingerprint { get; }

        /// <summary>
        /// Generates a fresh RSA-2048 key and a self-signed X.509 v3 certificate valid from one day ago
        /// through ten years from now, then wraps the certificate and private key in a PKCS#12 bundle.
        /// </summary>
        /// <returns>The generated device identity. The key material exported from the RSA provider is zeroed before returning.</returns>
        /// <exception cref="CryptographicException">The platform RSA provider could not produce a complete 2048-bit private key.</exception>
        public static UniversalSendTlsIdentity Create()
        {
            using (var rsa = RSA.Create())
            {
                rsa.KeySize = RsaKeySizeBits;
                if (rsa.KeySize != RsaKeySizeBits)
                    throw new CryptographicException("The RSA provider did not accept a 2048-bit key size.");

                var parameters = rsa.ExportParameters(true);
                try
                {
                    if (!HasCompletePrivateKey(parameters) || GetModulusBitLength(parameters.Modulus) != RsaKeySizeBits)
                    {
                        throw new CryptographicException(
                            "RSA key generation did not export a complete 2048-bit private key.");
                    }

                    var now = DateTimeOffset.UtcNow;
                    return CreateCore(
                        parameters,
                        TruncateToSeconds(now.AddDays(-DefaultValidityDaysBefore)),
                        TruncateToSeconds(now.AddYears(DefaultValidityYearsAfter)),
                        CreateSerialNumber());
                }
                finally
                {
                    ClearPrivateParameters(parameters);
                }
            }
        }

        /// <summary>
        /// Deterministic core used by tests and by the public factories: every certificate input is supplied
        /// by the caller. The PFX still receives fresh random salts and a fresh localKeyId on each call.
        /// </summary>
        internal static UniversalSendTlsIdentity Create(
            RSAParameters parameters,
            DateTimeOffset notBefore,
            DateTimeOffset notAfter,
            byte[] serialNumber)
        {
            ValidateParameters(parameters);
            ValidateSerialNumber(serialNumber);

            var from = TruncateToSeconds(notBefore);
            var to = TruncateToSeconds(notAfter);
            if (from >= to)
                throw new ArgumentException("notAfter must be later than notBefore.", nameof(notAfter));

            return CreateCore(parameters, from, to, serialNumber);
        }

        private static UniversalSendTlsIdentity CreateCore(
            RSAParameters parameters,
            DateTimeOffset notBefore,
            DateTimeOffset notAfter,
            byte[] serialNumber)
        {
            var certificateDer = TlsCertificateBuilder.Build(parameters, notBefore, notAfter, serialNumber);
            var pfx = TlsPkcs12Builder.Build(certificateDer, parameters, PfxPassword);
            return new UniversalSendTlsIdentity(certificateDer, pfx);
        }

        private static byte[] CreateSerialNumber()
        {
            var serialNumber = new byte[SerialNumberSize];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(serialNumber);
            }

            // Clear the high bit so DER encodes a positive integer without a leading zero octet,
            // and force a non-zero value as required by RFC 5280.
            serialNumber[0] &= 0x7F;
            serialNumber[serialNumber.Length - 1] |= 0x01;
            return serialNumber;
        }

        private static void ValidateSerialNumber(byte[] serialNumber)
        {
            if (serialNumber == null)
                throw new ArgumentNullException(nameof(serialNumber));
            if (serialNumber.Length == 0 || serialNumber.Length > MaximumSerialNumberSize)
                throw new ArgumentException("A certificate serial number must be 1 to 20 octets.", nameof(serialNumber));
            if ((serialNumber[0] & 0x80) != 0)
                throw new ArgumentException(
                    "A certificate serial number must be a positive big-endian magnitude with the high bit clear.",
                    nameof(serialNumber));

            var nonZero = false;
            foreach (var value in serialNumber)
            {
                if (value != 0)
                {
                    nonZero = true;
                    break;
                }
            }

            if (!nonZero)
                throw new ArgumentException("A certificate serial number must be non-zero.", nameof(serialNumber));
        }

        private static void ValidateParameters(RSAParameters parameters)
        {
            if (!HasCompletePrivateKey(parameters))
            {
                throw new ArgumentException(
                    "RSA parameters must include a modulus, public exponent and all private CRT components.",
                    nameof(parameters));
            }

            if (GetModulusBitLength(parameters.Modulus) != RsaKeySizeBits)
                throw new ArgumentException("RSA modulus must be 2048 bits.", nameof(parameters));
        }

        private static bool HasCompletePrivateKey(RSAParameters parameters)
        {
            return IsNonEmpty(parameters.Modulus)
                && IsNonEmpty(parameters.Exponent)
                && IsNonEmpty(parameters.D)
                && IsNonEmpty(parameters.P)
                && IsNonEmpty(parameters.Q)
                && IsNonEmpty(parameters.DP)
                && IsNonEmpty(parameters.DQ)
                && IsNonEmpty(parameters.InverseQ);
        }

        private static bool IsNonEmpty(byte[] value)
        {
            return value != null && value.Length > 0;
        }

        private static int GetModulusBitLength(byte[] modulus)
        {
            if (modulus == null)
                return 0;

            var firstNonZero = 0;
            while (firstNonZero < modulus.Length && modulus[firstNonZero] == 0)
                firstNonZero++;

            if (firstNonZero == modulus.Length)
                return 0;

            var bits = (modulus.Length - firstNonZero - 1) * 8;
            var leadingByte = modulus[firstNonZero];
            while (leadingByte > 0)
            {
                bits++;
                leadingByte >>= 1;
            }

            return bits;
        }

        private static DateTimeOffset TruncateToSeconds(DateTimeOffset value)
        {
            var utc = value.UtcDateTime;
            return new DateTimeOffset(
                utc.Year,
                utc.Month,
                utc.Day,
                utc.Hour,
                utc.Minute,
                utc.Second,
                TimeSpan.Zero);
        }

        private static void ClearPrivateParameters(RSAParameters parameters)
        {
            Clear(parameters.D);
            Clear(parameters.P);
            Clear(parameters.Q);
            Clear(parameters.DP);
            Clear(parameters.DQ);
            Clear(parameters.InverseQ);
        }

        private static void Clear(byte[] value)
        {
            if (value != null)
                Array.Clear(value, 0, value.Length);
        }
    }
}
