using System;
using System.Security.Cryptography;

namespace UniversalSend.Models.Protocol
{
    /// <summary>
    /// Writes a password-protected PKCS#12 bundle containing one X.509 certificate and one RSA private key.
    /// The bundle uses the legacy PKCS#12 password mode (pbeWithSHAAnd3-KeyTripleDES-CBC + HMAC-SHA1 MAC)
    /// because Windows builds before 1709, including Windows 10 Mobile 15063, cannot import AES256-SHA256 PFX files.
    /// The certificate itself is signed with SHA-256; SHA-1 is used only by the legacy PKCS#12 envelope.
    /// </summary>
    internal static class TlsPkcs12Builder
    {
        private const int Iterations = 2048;
        private const int SaltSize = 8;
        private const int MacSaltSize = 20;
        private const int LocalKeyIdSize = 20;
        private const int TripleDesKeySize = 24;
        private const int TripleDesIvSize = 8;
        private const int Sha1BlockSize = 64;
        private const int Sha1DigestSize = 20;

        /// <summary>Builds the PFX and returns its DER encoding.</summary>
        public static byte[] Build(byte[] certificateDer, RSAParameters parameters, string password)
        {
            if (certificateDer == null)
                throw new ArgumentNullException(nameof(certificateDer));
            if (password == null)
                throw new ArgumentNullException(nameof(password));

            var localKeyId = RandomBytes(LocalKeyIdSize);

            // Keep the certificate bag and the shrouded key bag in separate encryptedData ContentInfos,
            // matching the layout Windows and OpenSSL produce for password-protected PFX files.
            var authenticatedSafe = DerEncoding.Sequence(
                BuildEncryptedData(BuildCertSafeContents(certificateDer, localKeyId), password),
                BuildEncryptedData(BuildKeySafeContents(parameters, localKeyId, password), password));

            var authSafe = DerEncoding.Sequence(
                DerEncoding.ObjectIdentifier(TlsOids.Pkcs7Data),
                DerEncoding.ContextExplicit(0, DerEncoding.OctetString(authenticatedSafe)));

            return DerEncoding.Sequence(
                DerEncoding.NonNegativeInteger(3), // PFX v3
                authSafe,
                BuildMacData(authenticatedSafe, password));
        }

        private static byte[] BuildCertSafeContents(byte[] certificateDer, byte[] localKeyId)
        {
            var certBag = DerEncoding.Sequence(
                DerEncoding.ObjectIdentifier(TlsOids.CertBag),
                DerEncoding.ContextExplicit(0, DerEncoding.Sequence(
                    DerEncoding.ObjectIdentifier(TlsOids.X509Certificate),
                    DerEncoding.ContextExplicit(0, DerEncoding.OctetString(certificateDer)))),
                BuildLocalKeyIdAttributes(localKeyId));

            return DerEncoding.Sequence(certBag);
        }

        private static byte[] BuildKeySafeContents(RSAParameters parameters, byte[] localKeyId, string password)
        {
            var privateKeyInfo = BuildPrivateKeyInfo(parameters);
            var keyBag = DerEncoding.Sequence(
                DerEncoding.ObjectIdentifier(TlsOids.Pkcs8ShroudedKeyBag),
                DerEncoding.ContextExplicit(0, BuildEncryptedPrivateKeyInfo(privateKeyInfo, password)),
                BuildLocalKeyIdAttributes(localKeyId));

            return DerEncoding.Sequence(keyBag);
        }

        private static byte[] BuildLocalKeyIdAttributes(byte[] localKeyId)
        {
            return DerEncoding.Set(
                DerEncoding.Sequence(
                    DerEncoding.ObjectIdentifier(TlsOids.LocalKeyId),
                    DerEncoding.Set(DerEncoding.OctetString(localKeyId))));
        }

        private static byte[] BuildEncryptedData(byte[] safeContents, string password)
        {
            var salt = RandomBytes(SaltSize);
            var ciphertext = Encrypt3Des(safeContents, password, salt);

            var encryptedContentInfo = DerEncoding.Sequence(
                DerEncoding.ObjectIdentifier(TlsOids.Pkcs7Data),
                BuildPbeAlgorithm(salt),
                DerEncoding.ContextPrimitive(0, ciphertext));

            var encryptedData = DerEncoding.Sequence(
                DerEncoding.NonNegativeInteger(0),
                encryptedContentInfo);

            return DerEncoding.Sequence(
                DerEncoding.ObjectIdentifier(TlsOids.Pkcs7EncryptedData),
                DerEncoding.ContextExplicit(0, encryptedData));
        }

        private static byte[] BuildEncryptedPrivateKeyInfo(byte[] privateKeyInfo, string password)
        {
            var salt = RandomBytes(SaltSize);
            return DerEncoding.Sequence(
                BuildPbeAlgorithm(salt),
                DerEncoding.OctetString(Encrypt3Des(privateKeyInfo, password, salt)));
        }

        private static byte[] BuildPbeAlgorithm(byte[] salt)
        {
            return DerEncoding.Sequence(
                DerEncoding.ObjectIdentifier(TlsOids.PbeWithShaAnd3KeyTripleDesCbc),
                DerEncoding.Sequence(
                    DerEncoding.OctetString(salt),
                    DerEncoding.NonNegativeInteger(Iterations)));
        }

        private static byte[] BuildPrivateKeyInfo(RSAParameters parameters)
        {
            var rsaPrivateKey = DerEncoding.Sequence(
                DerEncoding.NonNegativeInteger(0), // RSAPrivateKey version
                DerEncoding.PositiveInteger(parameters.Modulus),
                DerEncoding.PositiveInteger(parameters.Exponent),
                DerEncoding.PositiveInteger(parameters.D),
                DerEncoding.PositiveInteger(parameters.P),
                DerEncoding.PositiveInteger(parameters.Q),
                DerEncoding.PositiveInteger(parameters.DP),
                DerEncoding.PositiveInteger(parameters.DQ),
                DerEncoding.PositiveInteger(parameters.InverseQ));

            return DerEncoding.Sequence(
                DerEncoding.NonNegativeInteger(0), // PrivateKeyInfo version
                DerEncoding.Sequence(
                    DerEncoding.ObjectIdentifier(TlsOids.RsaEncryption),
                    DerEncoding.Null()),
                DerEncoding.OctetString(rsaPrivateKey));
        }

        private static byte[] BuildMacData(byte[] authenticatedSafe, string password)
        {
            var macSalt = RandomBytes(MacSaltSize);
            var macKey = DeriveKey(password, macSalt, 3, Sha1DigestSize, Iterations);
            byte[] mac;
            try
            {
                using (var hmac = new HMACSHA1(macKey))
                {
                    mac = hmac.ComputeHash(authenticatedSafe);
                }
            }
            finally
            {
                Array.Clear(macKey, 0, macKey.Length);
            }

            var digestInfo = DerEncoding.Sequence(
                DerEncoding.Sequence(
                    DerEncoding.ObjectIdentifier(TlsOids.Sha1),
                    DerEncoding.Null()),
                DerEncoding.OctetString(mac));

            return DerEncoding.Sequence(
                digestInfo,
                DerEncoding.OctetString(macSalt),
                DerEncoding.NonNegativeInteger(Iterations));
        }

        private static byte[] Encrypt3Des(byte[] plaintext, string password, byte[] salt)
        {
            var key = DeriveKey(password, salt, 1, TripleDesKeySize, Iterations);
            var iv = DeriveKey(password, salt, 2, TripleDesIvSize, Iterations);
            try
            {
                SetOddParity(key);
                using (var tripleDes = TripleDES.Create())
                {
                    tripleDes.Mode = CipherMode.CBC;
                    tripleDes.Padding = PaddingMode.PKCS7;
                    tripleDes.Key = key;
                    tripleDes.IV = iv;
                    using (var encryptor = tripleDes.CreateEncryptor())
                    {
                        return encryptor.TransformFinalBlock(plaintext, 0, plaintext.Length);
                    }
                }
            }
            finally
            {
                Array.Clear(key, 0, key.Length);
                Array.Clear(iv, 0, iv.Length);
            }
        }

        /// <summary>
        /// PKCS#12 key derivation (RFC 7292 Appendix B.2) with SHA-1: block size v = 64 bytes,
        /// digest size u = 20 bytes, password as a NUL-terminated BMPString.
        /// </summary>
        private static byte[] DeriveKey(string password, byte[] salt, byte id, int length, int iterations)
        {
            if (password == null)
                throw new ArgumentNullException(nameof(password));
            if (salt == null)
                throw new ArgumentNullException(nameof(salt));
            if (length <= 0)
                throw new ArgumentOutOfRangeException(nameof(length));
            if (iterations <= 0)
                throw new ArgumentOutOfRangeException(nameof(iterations));

            var passwordBytes = EncodeBmpPassword(password);
            var diversifier = new byte[Sha1BlockSize];
            for (var i = 0; i < diversifier.Length; i++)
                diversifier[i] = id;

            var saltBlock = RepeatToBlockMultiple(salt);
            var passwordBlock = RepeatToBlockMultiple(passwordBytes);
            var buffer = new byte[saltBlock.Length + passwordBlock.Length];
            Buffer.BlockCopy(saltBlock, 0, buffer, 0, saltBlock.Length);
            Buffer.BlockCopy(passwordBlock, 0, buffer, saltBlock.Length, passwordBlock.Length);

            var result = new byte[length];
            var resultOffset = 0;
            try
            {
                using (var sha1 = SHA1.Create())
                {
                    while (resultOffset < length)
                    {
                        // A = SHA1^iterations(D || I)
                        var firstInput = new byte[diversifier.Length + buffer.Length];
                        Buffer.BlockCopy(diversifier, 0, firstInput, 0, diversifier.Length);
                        Buffer.BlockCopy(buffer, 0, firstInput, diversifier.Length, buffer.Length);
                        var digest = sha1.ComputeHash(firstInput);
                        for (var i = 1; i < iterations; i++)
                            digest = sha1.ComputeHash(digest);

                        var copyLength = Math.Min(digest.Length, length - resultOffset);
                        Buffer.BlockCopy(digest, 0, result, resultOffset, copyLength);
                        resultOffset += copyLength;
                        if (resultOffset >= length)
                            break;

                        // B is A repeated/truncated to one SHA-1 input block; add B + 1 to every v-byte block of I.
                        var block = new byte[Sha1BlockSize];
                        for (var i = 0; i < block.Length; i++)
                            block[i] = digest[i % digest.Length];

                        for (var blockOffset = 0; blockOffset < buffer.Length; blockOffset += Sha1BlockSize)
                        {
                            var carry = 1;
                            for (var position = Sha1BlockSize - 1; position >= 0; position--)
                            {
                                var sum = buffer[blockOffset + position] + block[position] + carry;
                                buffer[blockOffset + position] = (byte)sum;
                                carry = sum >> 8;
                            }
                        }
                    }
                }
            }
            finally
            {
                Array.Clear(passwordBytes, 0, passwordBytes.Length);
                Array.Clear(buffer, 0, buffer.Length);
            }

            return result;
        }

        private static byte[] EncodeBmpPassword(string password)
        {
            // BMPString characters in big-endian order followed by the required two NUL bytes.
            var bytes = new byte[(password.Length + 1) * 2];
            for (var i = 0; i < password.Length; i++)
            {
                bytes[i * 2] = (byte)(password[i] >> 8);
                bytes[i * 2 + 1] = (byte)password[i];
            }

            return bytes;
        }

        private static byte[] RepeatToBlockMultiple(byte[] value)
        {
            if (value == null || value.Length == 0)
                return new byte[0];

            var blockCount = (value.Length + Sha1BlockSize - 1) / Sha1BlockSize;
            var repeated = new byte[blockCount * Sha1BlockSize];
            for (var i = 0; i < repeated.Length; i++)
                repeated[i] = value[i % value.Length];
            return repeated;
        }

        private static void SetOddParity(byte[] key)
        {
            for (var i = 0; i < key.Length; i++)
            {
                var value = (byte)(key[i] & 0xFE);
                var ones = 0;
                for (var bit = 1; bit < 8; bit++)
                {
                    if ((value & (1 << bit)) != 0)
                        ones++;
                }

                key[i] = (byte)(value | ((ones & 1) == 0 ? 1 : 0));
            }
        }

        private static byte[] RandomBytes(int length)
        {
            var bytes = new byte[length];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(bytes);
            }

            return bytes;
        }
    }
}
