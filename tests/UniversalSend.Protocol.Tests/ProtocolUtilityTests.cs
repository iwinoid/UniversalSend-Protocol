using System.Collections.Generic;
using System.Text;
using System.Text.RegularExpressions;
using UniversalSend.Models.Protocol;

namespace UniversalSend.Protocol.Tests;

public class ProtocolUtilityTests
{
    [Fact]
    public void Sha256_hex_matches_known_vector()
    {
        Assert.Equal("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ProtocolCrypto.Sha256Hex(Encoding.UTF8.GetBytes("abc")));
    }

    [Fact]
    public void Certificate_fingerprint_is_uppercase_hex_of_der_bytes()
    {
        var der = new byte[] { 0x30, 0x82, 0x01, 0x0A, 0xAB, 0xCD };
        var fp = ProtocolCrypto.CertificateFingerprint(der);
        Assert.Matches("^[0-9A-F]{64}$", fp);
        Assert.Equal(ProtocolCrypto.Sha256Hex(der).ToUpperInvariant(), fp);
    }

    [Fact]
    public void Random_tokens_are_url_safe_hex_and_not_repeated()
    {
        var tokens = new HashSet<string>();
        for (var i = 0; i < 100; i++)
        {
            var t = ProtocolCrypto.CreateRandomToken(16);
            Assert.Matches("^[0-9a-f]{32}$", t);
            Assert.True(tokens.Add(t));
        }
    }

    [Fact]
    public void Query_builder_percent_encodes_reserved_and_unicode_characters()
    {
        var query = ProtocolHelpers.BuildQuery(new[]
        {
            new KeyValuePair<string, string>("sessionId", "a&b=c+d/e?f"),
            new KeyValuePair<string, string>("fileId", "文件 1"),
            new KeyValuePair<string, string>("token", ""),
            new KeyValuePair<string, string>("pin", null),
        });

        Assert.Equal("sessionId=a%26b%3Dc%2Bd%2Fe%3Ff&fileId=%E6%96%87%E4%BB%B6%201&token=", query);
    }

    [Theory]
    [InlineData("photo.jpg", "image/jpeg")]
    [InlineData("PHOTO.JPEG", "image/jpeg")]
    [InlineData("clip.mp4", "video/mp4")]
    [InlineData("notes.txt", "text/plain")]
    [InlineData("Manual.PDF", "application/pdf")]
    [InlineData("archive.zip", "application/zip")]
    [InlineData("unknown.xyzabc", "application/octet-stream")]
    [InlineData("noext", "application/octet-stream")]
    public void Mime_lookup_uses_extension_and_octet_stream_fallback(string name, string expected)
    {
        Assert.Equal(expected, ProtocolHelpers.GetMimeType(name));
    }

    [Theory]
    [InlineData("../../evil.txt", "evil.txt")]
    [InlineData("C:\\Windows\\system32\\bad?.txt", "bad_.txt")]
    [InlineData("a\u0001b\nc.txt", "abc.txt")]
    [InlineData("report...", "report")]
    [InlineData("   ", "file")]
    [InlineData("", "file")]
    [InlineData("..", "file")]
    [InlineData("CON.txt", "_CON.txt")]
    public void File_names_are_reduced_to_safe_leaf_names(string input, string expected)
    {
        Assert.Equal(expected, ProtocolHelpers.SanitizeFileName(input));
    }

    [Fact]
    public void Duplicate_names_use_numbered_suffix_case_insensitively()
    {
        var existing = new HashSet<string>(new[] { "report.txt", "report (1).txt", "README" }, StringComparer.OrdinalIgnoreCase);
        Assert.Equal("Report (2).TXT", ProtocolHelpers.MakeUniqueFileName("Report.TXT", existing));
        Assert.Equal("readme (1)", ProtocolHelpers.MakeUniqueFileName("readme", existing));
        Assert.Equal("new.bin", ProtocolHelpers.MakeUniqueFileName("new.bin", existing));
    }
}
