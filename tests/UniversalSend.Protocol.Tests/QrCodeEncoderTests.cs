using System;
using System.Text;
using UniversalSend.Models.Protocol;
using Xunit;

namespace UniversalSend.Protocol.Tests
{
    public class QrCodeEncoderTests
    {
        [Theory]
        [InlineData("http://192.168.31.197:53317/", 29)]
        [InlineData("http://10.0.0.5:53317/", 25)]
        [InlineData("HELLO WORLD 1234567890", 25)]
        [InlineData("https://example.com/a/b/c?x=1&y=2", 29)]
        public void Url_sized_payloads_use_expected_symbol_size(string text, int expectedSize)
        {
            var matrix = QrCodeEncoder.EncodeText(text);
            Assert.Equal(expectedSize, matrix.Size);
        }

        [Fact]
        public void Finder_patterns_are_placed_at_three_corners()
        {
            var matrix = QrCodeEncoder.EncodeText("http://192.168.1.2:53317/");
            Assert.True(matrix.IsDark(0, 0));
            Assert.True(matrix.IsDark(6, 6));
            Assert.False(matrix.IsDark(1, 1));
            Assert.False(matrix.IsDark(5, 5));
            Assert.True(matrix.IsDark(2, 2));
            Assert.True(matrix.IsDark(4, 4));
            Assert.True(matrix.IsDark(0, matrix.Size - 7));
            Assert.True(matrix.IsDark(matrix.Size - 7, 0));
            Assert.True(matrix.IsDark(matrix.Size - 7, 6));
            Assert.True(matrix.IsDark(6, matrix.Size - 7));
        }

        [Fact]
        public void Encoding_is_deterministic_and_data_dependent()
        {
            var first = QrCodeEncoder.EncodeText("http://192.168.1.2:53317/");
            var second = QrCodeEncoder.EncodeText("http://192.168.1.2:53317/");
            var other = QrCodeEncoder.EncodeText("http://192.168.1.3:53317/");
            var different = false;
            for (var y = 0; y < first.Size; y++)
            {
                for (var x = 0; x < first.Size; x++)
                {
                    Assert.Equal(first.IsDark(x, y), second.IsDark(x, y));
                    if (first.IsDark(x, y) != other.IsDark(x, y))
                        different = true;
                }
            }
            Assert.True(different);
        }

        [Fact]
        public void Multi_block_versions_encode_long_payloads()
        {
            var text = new string('A', 179);
            var matrix = QrCodeEncoder.EncodeText(text);
            Assert.True(matrix.Size > 29);
            Assert.True(matrix.Size <= 53);
        }

        [Fact]
        public void Oversized_payload_is_rejected()
        {
            Assert.Throws<ArgumentException>(() => QrCodeEncoder.EncodeText(new string('x', 2000)));
        }

        [Fact]
        public void Utf8_text_is_encoded_by_byte_length()
        {
            var matrix = QrCodeEncoder.EncodeText("中文测试：局域网分享链接");
            Assert.Equal(29, matrix.Size);
            Assert.True(matrix.Size > 0);
            Assert.Equal(36, Encoding.UTF8.GetByteCount("中文测试：局域网分享链接"));
        }
    }
}
