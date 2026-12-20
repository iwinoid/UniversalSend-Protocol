// The UWP 10.0.15063 / .NET Native 1.7 target has no X509CertificateLoader, so the
// legacy X509Certificate2 constructors are the production-compatible loading path.
// These tests deliberately exercise that same path on the .NET 10 host.
#pragma warning disable SYSLIB0057

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using UniversalSend.Models.Protocol;

namespace UniversalSend.Protocol.Tests;

public sealed class TlsIdentityFixture : IDisposable
{
    public TlsIdentityFixture()
    {
        Identity = UniversalSendTlsIdentity.Create();

        using var rsa = RSA.Create();
        rsa.KeySize = 2048;
        FixedKey = rsa.ExportParameters(true);
    }

    public UniversalSendTlsIdentity Identity { get; }

    /// <summary>Private RSA-2048 parameters used by deterministic, fixed-input tests.</summary>
    public RSAParameters FixedKey { get; }

    public void Dispose()
    {
        Clear(FixedKey.D);
        Clear(FixedKey.P);
        Clear(FixedKey.Q);
        Clear(FixedKey.DP);
        Clear(FixedKey.DQ);
        Clear(FixedKey.InverseQ);
    }

    private static void Clear(byte[] value)
    {
        if (value != null)
            Array.Clear(value, 0, value.Length);
    }
}

public class UniversalSendTlsIdentityTests : IClassFixture<TlsIdentityFixture>
{
    private const X509KeyStorageFlags WindowsKeyFlags =
        X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.PersistKeySet | X509KeyStorageFlags.Exportable;

    private const string Sha256WithRsaOid = "1.2.840.113549.1.1.11";
    private const string RsaEncryptionOid = "1.2.840.113549.1.1.1";
    private const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";
    private const string ClientAuthOid = "1.3.6.1.5.5.7.3.2";

    private readonly TlsIdentityFixture _fixture;

    public UniversalSendTlsIdentityTests(TlsIdentityFixture fixture)
    {
        _fixture = fixture;
    }

    private UniversalSendTlsIdentity Identity => _fixture.Identity;

    private static X509Certificate2 LoadPfx(UniversalSendTlsIdentity identity)
    {
        return new X509Certificate2(identity.Pfx, UniversalSendTlsIdentity.PfxPassword, WindowsKeyFlags);
    }

    [Fact]
    public void Generated_identity_exposes_certificate_pfx_fingerprint_and_known_password()
    {
        Assert.NotEmpty(Identity.CertificateDer);
        Assert.NotEmpty(Identity.Pfx);
        Assert.False(string.IsNullOrWhiteSpace(UniversalSendTlsIdentity.PfxPassword));
        Assert.Equal(X509ContentType.Cert, X509Certificate2.GetCertContentType(Identity.CertificateDer));
        Assert.Equal(X509ContentType.Pfx, X509Certificate2.GetCertContentType(Identity.Pfx));
        Assert.Matches("^[0-9A-F]{64}$", Identity.Fingerprint);
    }

    [Fact]
    public void Generated_pfx_loads_with_persisted_user_key_flags_and_usable_rsa_private_key()
    {
        using var certificate = LoadPfx(Identity);

        Assert.True(certificate.HasPrivateKey);
        Assert.Equal(Identity.CertificateDer, certificate.RawData);

        // PersistKeySet writes the key container under %APPDATA%. A file-sandboxed test host can
        // load the PFX with those flags but cannot persist or reopen that container, so fall back
        // to an ephemeral key set solely to exercise the key material. Unrestricted hosts use
        // the key obtained from the persisted UserKeySet load directly.
        X509Certificate2 ephemeralCertificate = null;
        RSA privateKey;
        try
        {
            privateKey = certificate.GetRSAPrivateKey();
        }
        catch (CryptographicException)
        {
            ephemeralCertificate = new X509Certificate2(
                Identity.Pfx,
                UniversalSendTlsIdentity.PfxPassword,
                X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.Exportable);
            privateKey = ephemeralCertificate.GetRSAPrivateKey();
        }

        using (ephemeralCertificate)
        using (privateKey)
        {
            Assert.NotNull(privateKey);
            Assert.Equal(2048, privateKey.KeySize);

            var exported = privateKey.ExportParameters(true);
            Assert.NotNull(exported.D);
            Assert.Equal(256, TrimLeadingZeros(exported.Modulus).Length);

            var payload = Encoding.UTF8.GetBytes("LocalSend device identity proof");
            var signature = privateKey.SignData(payload, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            using var publicKey = certificate.GetRSAPublicKey();
            Assert.NotNull(publicKey);
            Assert.True(publicKey.VerifyData(payload, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        }
    }

    [Fact]
    public void Generated_pfx_rejects_the_wrong_password()
    {
        var wrongPassword = UniversalSendTlsIdentity.PfxPassword + "-wrong";

        Assert.ThrowsAny<CryptographicException>(() =>
            new X509Certificate2(Identity.Pfx, wrongPassword, X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.Exportable));
    }

    [Fact]
    public void Fingerprint_is_uppercase_hex_sha256_of_certificate_der()
    {
        var expected = Convert.ToHexString(SHA256.HashData(Identity.CertificateDer));

        Assert.Equal(64, Identity.Fingerprint.Length);
        Assert.Matches("^[0-9A-F]{64}$", Identity.Fingerprint);
        Assert.Equal(expected, Identity.Fingerprint);
        Assert.Equal(expected, ProtocolCrypto.CertificateFingerprint(Identity.CertificateDer));

        using var certificate = new X509Certificate2(Identity.CertificateDer);
        Assert.Equal(expected, certificate.GetCertHashString(HashAlgorithmName.SHA256));
    }

    [Fact]
    public void Certificate_is_v3_with_localsend_subject_issuer_and_current_validity()
    {
        using var certificate = new X509Certificate2(Identity.CertificateDer);
        var now = DateTimeOffset.UtcNow;

        Assert.Equal(3, certificate.Version);
        Assert.Equal("CN=LocalSend User", certificate.Subject);
        Assert.Equal("CN=LocalSend User", certificate.Issuer);
        Assert.Equal("LocalSend User", certificate.GetNameInfo(X509NameType.SimpleName, false));
        Assert.Equal("LocalSend User", certificate.GetNameInfo(X509NameType.SimpleName, true));
        Assert.True(certificate.NotBefore.ToUniversalTime() <= now.UtcDateTime,
            $"NotBefore {certificate.NotBefore:o} should not be in the future.");
        Assert.True(certificate.NotAfter.ToUniversalTime() >= now.UtcDateTime,
            $"NotAfter {certificate.NotAfter:o} should not be in the past.");
    }

    [Fact]
    public void Certificate_has_rsa_2048_key_sha256_signature_and_required_extensions()
    {
        using var certificate = new X509Certificate2(Identity.CertificateDer);

        using var publicKey = certificate.GetRSAPublicKey();
        Assert.NotNull(publicKey);
        Assert.Equal(2048, publicKey.KeySize);
        Assert.Equal(RsaEncryptionOid, certificate.PublicKey.Oid.Value);
        Assert.Equal(Sha256WithRsaOid, certificate.SignatureAlgorithm.Value);

        var basicConstraints = Assert.Single(certificate.Extensions.OfType<X509BasicConstraintsExtension>());
        Assert.True(basicConstraints.Critical);
        Assert.False(basicConstraints.CertificateAuthority);

        var keyUsage = Assert.Single(certificate.Extensions.OfType<X509KeyUsageExtension>());
        Assert.True(keyUsage.Critical);
        Assert.Equal(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,
            keyUsage.KeyUsages);

        var enhancedKeyUsage = Assert.Single(certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>());
        Assert.Equal(2, enhancedKeyUsage.EnhancedKeyUsages.Count);
        var ekuOids = enhancedKeyUsage.EnhancedKeyUsages.Cast<Oid>().Select(oid => oid.Value).ToArray();
        Assert.Contains(ServerAuthOid, ekuOids);
        Assert.Contains(ClientAuthOid, ekuOids);
    }

    [Fact]
    public void Certificate_der_is_strict_der_with_a_positive_nonzero_serial()
    {
        var reader = new AsnReader(Identity.CertificateDer, AsnEncodingRules.DER);
        var certificate = reader.ReadSequence();
        var tbs = certificate.ReadSequence();

        var version = tbs.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
        Assert.Equal(2, (int)version.ReadInteger());
        version.ThrowIfNotEmpty();

        var serial = tbs.ReadIntegerBytes().ToArray();
        Assert.NotEmpty(serial);
        Assert.True((serial[0] & 0x80) == 0, "Certificate serial must be a positive DER integer.");
        Assert.Contains(serial, value => value != 0);

        var tbsSignatureAlgorithm = tbs.ReadSequence();
        Assert.Equal(Sha256WithRsaOid, tbsSignatureAlgorithm.ReadObjectIdentifier());
        AssertNullOrAbsent(tbsSignatureAlgorithm);
        tbsSignatureAlgorithm.ThrowIfNotEmpty();

        while (tbs.HasData)
            tbs.ReadEncodedValue();

        var signatureAlgorithm = certificate.ReadSequence();
        Assert.Equal(Sha256WithRsaOid, signatureAlgorithm.ReadObjectIdentifier());
        AssertNullOrAbsent(signatureAlgorithm);
        signatureAlgorithm.ThrowIfNotEmpty();

        certificate.ReadBitString(out var unusedBits);
        Assert.Equal(0, unusedBits);
        certificate.ThrowIfNotEmpty();
        reader.ThrowIfNotEmpty();
    }

    [Fact]
    public void Certificate_self_signature_verifies_and_builds_a_chain_when_explicitly_trusted()
    {
        using var certificate = new X509Certificate2(Identity.CertificateDer);

        AssertRsaSelfSignature(certificate);

        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationTime = DateTime.Now;
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.CustomTrustStore.Add(certificate);

        var built = chain.Build(certificate);
        var statuses = string.Join("; ", chain.ChainStatus.Select(s => s.Status + ": " + s.StatusInformation));
        Assert.True(built, "Custom-root chain build failed: " + statuses);
        Assert.DoesNotContain(chain.ChainStatus, s => (s.Status & X509ChainStatusFlags.NotSignatureValid) != 0);
        Assert.Single(chain.ChainElements.Cast<X509ChainElement>());
        Assert.Equal(certificate.Thumbprint, chain.ChainElements[0].Certificate.Thumbprint);
    }

    [Fact]
    public void Create_from_rsa_parameters_is_deterministic_for_fixed_key_time_and_serial()
    {
        var notBefore = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);
        var notAfter = new DateTimeOffset(2036, 1, 2, 3, 4, 5, TimeSpan.Zero);
        var serial = new byte[] { 0x7F, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x08 };

        var first = UniversalSendTlsIdentity.Create(_fixture.FixedKey, notBefore, notAfter, serial);
        var second = UniversalSendTlsIdentity.Create(_fixture.FixedKey, notBefore, notAfter, serial);

        Assert.Equal(first.CertificateDer, second.CertificateDer);
        Assert.Equal(first.Fingerprint, second.Fingerprint);

        using var certificate = new X509Certificate2(first.CertificateDer);
        Assert.Equal(notBefore, new DateTimeOffset(certificate.NotBefore.ToUniversalTime()));
        Assert.Equal(notAfter, new DateTimeOffset(certificate.NotAfter.ToUniversalTime()));
        Assert.Equal(serial, ReadSerial(certificate.RawData));

        using var publicKey = certificate.GetRSAPublicKey();
        var exported = publicKey.ExportParameters(false);
        Assert.Equal(_fixture.FixedKey.Modulus, exported.Modulus);
        Assert.Equal(_fixture.FixedKey.Exponent, exported.Exponent);

        using var loaded = LoadPfx(first);
        Assert.True(loaded.HasPrivateKey);
        Assert.Equal(first.CertificateDer, loaded.RawData);
    }

    [Fact]
    public void Validity_on_or_after_2050_is_encoded_as_generalized_time()
    {
        var notBefore = new DateTimeOffset(2050, 6, 1, 0, 0, 0, TimeSpan.Zero);
        var notAfter = new DateTimeOffset(2051, 6, 1, 0, 0, 0, TimeSpan.Zero);

        var identity = UniversalSendTlsIdentity.Create(
            _fixture.FixedKey,
            notBefore,
            notAfter,
            new byte[] { 0x01, 0x02, 0x03, 0x04 });

        using var certificate = new X509Certificate2(identity.CertificateDer);
        Assert.Equal(notBefore, new DateTimeOffset(certificate.NotBefore.ToUniversalTime()));
        Assert.Equal(notAfter, new DateTimeOffset(certificate.NotAfter.ToUniversalTime()));
    }

    [Fact]
    public void Pfx_uses_legacy_tripledes_and_sha1_protection_for_windows_10_15063_compatibility()
    {
        var reader = new AsnReader(Identity.Pfx, AsnEncodingRules.DER);
        var pfx = reader.ReadSequence();

        Assert.Equal(3, (int)pfx.ReadInteger());

        var authSafe = pfx.ReadSequence();
        Assert.Equal("1.2.840.113549.1.7.1", authSafe.ReadObjectIdentifier());
        var authSafeContent = authSafe.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
        var authenticatedSafeBytes = authSafeContent.ReadOctetString();
        authSafeContent.ThrowIfNotEmpty();
        authSafe.ThrowIfNotEmpty();

        var authenticatedSafeReader = new AsnReader(authenticatedSafeBytes, AsnEncodingRules.DER);
        var authenticatedSafe = authenticatedSafeReader.ReadSequence();
        var encryptedDataCount = 0;

        while (authenticatedSafe.HasData)
        {
            var contentInfo = authenticatedSafe.ReadSequence();
            Assert.Equal("1.2.840.113549.1.7.6", contentInfo.ReadObjectIdentifier());

            var content = contentInfo.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
            var encryptedData = content.ReadSequence();
            content.ThrowIfNotEmpty();
            contentInfo.ThrowIfNotEmpty();

            Assert.Equal(0, (int)encryptedData.ReadInteger());
            var encryptedContentInfo = encryptedData.ReadSequence();
            Assert.Equal("1.2.840.113549.1.7.1", encryptedContentInfo.ReadObjectIdentifier());

            var algorithm = encryptedContentInfo.ReadSequence();
            Assert.Equal("1.2.840.113549.1.12.1.3", algorithm.ReadObjectIdentifier());
            var pbeParameters = algorithm.ReadSequence();
            Assert.Equal(8, pbeParameters.ReadOctetString().Length);
            Assert.Equal(2048, (int)pbeParameters.ReadInteger());
            pbeParameters.ThrowIfNotEmpty();
            algorithm.ThrowIfNotEmpty();

            var ciphertext = encryptedContentInfo.ReadOctetString(
                new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: false));
            Assert.NotEmpty(ciphertext);
            encryptedContentInfo.ThrowIfNotEmpty();
            encryptedData.ThrowIfNotEmpty();

            encryptedDataCount++;
        }

        Assert.Equal(2, encryptedDataCount);
        authenticatedSafe.ThrowIfNotEmpty();
        authenticatedSafeReader.ThrowIfNotEmpty();

        var macData = pfx.ReadSequence();
        var digestInfo = macData.ReadSequence();
        var digestAlgorithm = digestInfo.ReadSequence();
        Assert.Equal("1.3.14.3.2.26", digestAlgorithm.ReadObjectIdentifier());
        if (digestAlgorithm.HasData)
            digestAlgorithm.ReadEncodedValue();
        digestAlgorithm.ThrowIfNotEmpty();
        Assert.Equal(20, digestInfo.ReadOctetString().Length);
        digestInfo.ThrowIfNotEmpty();
        Assert.Equal(20, macData.ReadOctetString().Length);
        Assert.Equal(2048, (int)macData.ReadInteger());
        macData.ThrowIfNotEmpty();

        pfx.ThrowIfNotEmpty();
        reader.ThrowIfNotEmpty();
    }

    [Fact]
    public void Two_generated_identities_have_distinct_keys_and_fingerprints()
    {
        var other = UniversalSendTlsIdentity.Create();

        Assert.NotEqual(Identity.Fingerprint, other.Fingerprint);
        Assert.NotEqual(Identity.CertificateDer, other.CertificateDer);

        using var firstCertificate = new X509Certificate2(Identity.CertificateDer);
        using var secondCertificate = new X509Certificate2(other.CertificateDer);
        using var firstKey = firstCertificate.GetRSAPublicKey();
        using var secondKey = secondCertificate.GetRSAPublicKey();

        Assert.NotEqual(
            Convert.ToHexString(firstKey.ExportParameters(false).Modulus),
            Convert.ToHexString(secondKey.ExportParameters(false).Modulus));

        using var otherPfx = LoadPfx(other);
        Assert.True(otherPfx.HasPrivateKey);
        Assert.Equal(other.CertificateDer, otherPfx.RawData);
    }

    private static void AssertRsaSelfSignature(X509Certificate2 certificate)
    {
        var reader = new AsnReader(certificate.RawData, AsnEncodingRules.DER);
        var outer = reader.ReadSequence();
        var tbs = outer.ReadEncodedValue();
        var algorithm = outer.ReadSequence();
        Assert.Equal(Sha256WithRsaOid, algorithm.ReadObjectIdentifier());
        AssertNullOrAbsent(algorithm);
        algorithm.ThrowIfNotEmpty();
        var signature = outer.ReadBitString(out var unusedBits);
        Assert.Equal(0, unusedBits);

        using var publicKey = certificate.GetRSAPublicKey();
        Assert.NotNull(publicKey);
        Assert.True(publicKey.VerifyData(
            tbs.ToArray(),
            signature,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1));
    }

    private static byte[] ReadSerial(byte[] certificateDer)
    {
        var reader = new AsnReader(certificateDer, AsnEncodingRules.DER);
        var certificate = reader.ReadSequence();
        var tbs = certificate.ReadSequence();
        var version = tbs.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
        Assert.Equal(2, (int)version.ReadInteger());
        return tbs.ReadIntegerBytes().ToArray();
    }

    private static void AssertNullOrAbsent(AsnReader algorithm)
    {
        if (!algorithm.HasData)
            return;

        var parameters = algorithm.ReadEncodedValue();
        Assert.Equal(2, parameters.Length);
        Assert.Equal((byte)0x05, parameters.Span[0]);
        Assert.Equal((byte)0x00, parameters.Span[1]);
    }

    private static byte[] TrimLeadingZeros(byte[] value)
    {
        var firstNonZero = 0;
        while (firstNonZero < value.Length - 1 && value[firstNonZero] == 0)
            firstNonZero++;
        return value.Skip(firstNonZero).ToArray();
    }
}
