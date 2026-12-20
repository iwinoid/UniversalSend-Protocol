using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace UniversalSend.Models.Protocol
{
    public sealed class StreamTransferResult
    {
        public long BytesTransferred { get; set; }
        public string Sha256Hex { get; set; }
    }

    /// <summary>Bounded-memory copy that computes SHA-256 while the bytes flow.</summary>
    public static class StreamTransfer
    {
        private const int BufferSize = 81920;

        public static async Task<StreamTransferResult> CopyAndHashAsync(
            Stream input,
            Stream output,
            IProgress<long> progress = null,
            CancellationToken cancellationToken = default(CancellationToken),
            long? maxBytes = null)
        {
            if (input == null) throw new ArgumentNullException(nameof(input));
            if (output == null) throw new ArgumentNullException(nameof(output));
            if (maxBytes.HasValue && maxBytes.Value < 0) throw new ArgumentOutOfRangeException(nameof(maxBytes));

            var buffer = new byte[BufferSize];
            long total = 0;
            using (var algorithm = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
            {
                while (true)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var read = await input.ReadAsync(buffer, 0, buffer.Length, cancellationToken).ConfigureAwait(false);
                    if (read == 0)
                        break;
                    if (maxBytes.HasValue && read > maxBytes.Value - total)
                        throw new HttpWireException(413, "Payload too large");
                    await output.WriteAsync(buffer, 0, read, cancellationToken).ConfigureAwait(false);
                    algorithm.AppendData(buffer, 0, read);
                    total += read;
                    if (progress != null)
                        progress.Report(total);
                }
                return new StreamTransferResult
                {
                    BytesTransferred = total,
                    Sha256Hex = ProtocolCrypto.ToHexString(algorithm.GetHashAndReset(), false),
                };
            }
        }
    }
}
