using System.Security.Cryptography;
using System.Text;
using UniversalSend.Models.Protocol;

namespace UniversalSend.Protocol.Tests;

public class StreamTransferTests
{
    [Fact]
    public async Task Copies_empty_stream_and_hashes_empty_input()
    {
        using var input = new MemoryStream();
        using var output = new MemoryStream();
        var result = await StreamTransfer.CopyAndHashAsync(input, output);

        Assert.Equal(0, result.BytesTransferred);
        Assert.Equal("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", result.Sha256Hex);
        Assert.Equal(0, output.Length);
    }

    [Fact]
    public async Task Copies_large_pattern_in_bounded_chunks_with_monotonic_progress()
    {
        var data = new byte[200_000];
        for (var i = 0; i < data.Length; i++) data[i] = (byte)(i % 251);
        using var input = new MemoryStream(data);
        using var output = new MemoryStream();
        var reports = new List<long>();
        var sync = new SynchronousProgress<long>(value => reports.Add(value));

        var result = await StreamTransfer.CopyAndHashAsync(input, output, sync, CancellationToken.None);

        Assert.Equal(data.Length, result.BytesTransferred);
        Assert.True(output.ToArray().SequenceEqual(data));
        using var sha = SHA256.Create();
        Assert.Equal(ProtocolCrypto.ToHexString(sha.ComputeHash(data), false), result.Sha256Hex);
        Assert.True(reports.Count >= 2);
        Assert.Equal(reports.OrderBy(x => x).ToArray(), reports.ToArray());
        Assert.Equal(data.Length, reports[^1]);
    }

    [Fact]
    public async Task Cancellation_stops_copy_and_throws()
    {
        using var input = new MemoryStream(new byte[100_000]);
        using var output = new MemoryStream();
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => StreamTransfer.CopyAndHashAsync(input, output, null, cts.Token));
        Assert.Equal(0, output.Length);
    }

    [Fact]
    public async Task Rejects_payload_larger_than_maximum_before_writing_the_excess()
    {
        using var input = new MemoryStream(new byte[10]);
        using var output = new MemoryStream();

        var ex = await Assert.ThrowsAsync<HttpWireException>(() =>
            StreamTransfer.CopyAndHashAsync(input, output, null, CancellationToken.None, maxBytes: 4));

        Assert.Equal(413, ex.StatusCode);
        Assert.Equal(0, output.Length);
    }

    [Fact]
    public async Task Accepts_payload_exactly_at_maximum()
    {
        using var input = new MemoryStream(new byte[10]);
        using var output = new MemoryStream();

        var result = await StreamTransfer.CopyAndHashAsync(input, output, null, CancellationToken.None, maxBytes: 10);

        Assert.Equal(10, result.BytesTransferred);
        Assert.Equal(10, output.Length);
    }

    private sealed class SynchronousProgress<T> : IProgress<T>
    {
        private readonly Action<T> _report;
        public SynchronousProgress(Action<T> report) => _report = report;
        public void Report(T value) => _report(value);
    }
}
