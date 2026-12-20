using System;
using System.Security.Cryptography;

namespace UniversalSend.Models.Protocol
{
    /// <summary>
    /// Builds the minimal LocalSend TLS leaf certificate profile with RSA/SHA-256 and hand-written DER,
    /// because the UWP 10.0.15063 profile has no CertificateRequest API.
    /// </summary>
    internal static class TlsCertificateBuilder
    {
        private const string CommonName = "LocalSend User";

        /// <summary>Creates a self-signed X.509 v3 certificate and returns its DER encoding.</summary>
        public static byte[] Build(
            RSAParameters parameters,
            DateTimeOffset notBefore,
            DateTimeOffset notAfter,
            byte[] serialNumber)
        {
            var signatureAlgorithm = DerEncoding.Sequence(
                DerEncoding.ObjectIdentifier(TlsOids.Sha256WithRsaEncryption),
                DerEncoding.Null());

            var name = DerEncoding.Sequence(
                DerEncoding.Set(
                    DerEncoding.Sequence(
                        DerEncoding.ObjectIdentifier(TlsOids.CommonName),
                        DerEncoding.Utf8String(CommonName))));

            var tbsCertificate = DerEncoding.Sequence(
                DerEncoding.ContextExplicit(0, DerEncoding.NonNegativeInteger(2)), // version v3
                DerEncoding.PositiveInteger(serialNumber),
                signatureAlgorithm,
                name,
                DerEncoding.Sequence(DerEncoding.Time(notBefore), DerEncoding.Time(notAfter)),
                name,
                BuildSubjectPublicKeyInfo(parameters),
                DerEncoding.ContextExplicit(3, BuildExtensions()));

            byte[] signature;
            using (var rsa = RSA.Create())
            {
                rsa.ImportParameters(parameters);
                signature = rsa.SignData(tbsCertificate, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            }

            return DerEncoding.Sequence(
                tbsCertificate,
                signatureAlgorithm,
                DerEncoding.BitString(signature, 0));
        }

        private static byte[] BuildSubjectPublicKeyInfo(RSAParameters parameters)
        {
            var rsaPublicKey = DerEncoding.Sequence(
                DerEncoding.PositiveInteger(parameters.Modulus),
                DerEncoding.PositiveInteger(parameters.Exponent));

            return DerEncoding.Sequence(
                DerEncoding.Sequence(
                    DerEncoding.ObjectIdentifier(TlsOids.RsaEncryption),
                    DerEncoding.Null()),
                DerEncoding.BitString(rsaPublicKey, 0));
        }

        private static byte[] BuildExtensions()
        {
            // BasicConstraints: cA defaults to FALSE, so the canonical value is an empty SEQUENCE.
            var basicConstraints = DerEncoding.Sequence(
                DerEncoding.ObjectIdentifier(TlsOids.BasicConstraints),
                DerEncoding.Boolean(true),
                DerEncoding.OctetString(DerEncoding.Sequence()));

            // KeyUsage: digitalSignature (bit 0) and keyEncipherment (bit 2), 5 unused bits.
            var keyUsage = DerEncoding.Sequence(
                DerEncoding.ObjectIdentifier(TlsOids.KeyUsage),
                DerEncoding.Boolean(true),
                DerEncoding.OctetString(DerEncoding.BitString(new byte[] { 0xA0 }, 5)));

            var extendedKeyUsage = DerEncoding.Sequence(
                DerEncoding.ObjectIdentifier(TlsOids.ExtendedKeyUsage),
                DerEncoding.OctetString(DerEncoding.Sequence(
                    DerEncoding.ObjectIdentifier(TlsOids.ServerAuth),
                    DerEncoding.ObjectIdentifier(TlsOids.ClientAuth))));

            return DerEncoding.Sequence(basicConstraints, keyUsage, extendedKeyUsage);
        }
    }
}
