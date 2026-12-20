using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace UniversalSend.Models.Protocol
{
    public sealed class HttpWireException : Exception
    {
        public int StatusCode { get; private set; }

        public HttpWireException(int statusCode, string message) : base(message)
        {
            StatusCode = statusCode;
        }
    }

    public sealed class HttpWireRequest
    {
        public string Method { get; internal set; }
        public string Path { get; internal set; }
        public string PeerAddress { get; internal set; }
        /// <summary>True when the request arrived over TLS. A missing fingerprint on TLS is invalid.</summary>
        public bool IsTls { get; internal set; }
        public string PeerCertificateFingerprint { get; internal set; }
        public Dictionary<string, string> Query { get; internal set; }
        public HttpRequestBody Body { get; internal set; }
    }

    public sealed class HttpRequestBody
    {
        private readonly HttpBodyStream _source;

        internal HttpRequestBody(HttpBodyStream source, long? length)
        {
            _source = source;
            Length = length;
        }

        /// <summary>Null for chunked transfer encoding.</summary>
        public long? Length { get; private set; }
        public Stream Stream { get { return _source; } }
        public bool IsComplete { get { return _source.IsComplete; } }

        public async Task<byte[]> ReadAllBytesAsync(int maxBytes, CancellationToken cancellationToken = default(CancellationToken))
        {
            if (maxBytes < 0)
                throw new ArgumentOutOfRangeException(nameof(maxBytes));
            using (var target = new MemoryStream())
            {
                var buffer = new byte[8192];
                long total = 0;
                while (true)
                {
                    var read = await _source.ReadAsync(buffer, 0, buffer.Length, cancellationToken).ConfigureAwait(false);
                    if (read == 0)
                        break;
                    total += read;
                    if (total > maxBytes)
                        throw new HttpWireException(413, "Payload too large");
                    target.Write(buffer, 0, read);
                }
                return target.ToArray();
            }
        }

        public async Task<string> ReadStringAsync(int maxBytes, CancellationToken cancellationToken = default(CancellationToken))
        {
            var bytes = await ReadAllBytesAsync(maxBytes, cancellationToken).ConfigureAwait(false);
            try
            {
                return new UTF8Encoding(false, true).GetString(bytes);
            }
            catch (DecoderFallbackException)
            {
                throw new HttpWireException(400, "Body is not valid UTF-8");
            }
        }
    }

    internal abstract class HttpBodyStream : Stream
    {
        public abstract bool IsComplete { get; }
        public override bool CanSeek { get { return false; } }
        public override bool CanWrite { get { return false; } }
        public override long Length { get { throw new NotSupportedException(); } }
        public override long Position
        {
            get { throw new NotSupportedException(); }
            set { throw new NotSupportedException(); }
        }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
        public override void SetLength(long value) { throw new NotSupportedException(); }
        public override void Write(byte[] buffer, int offset, int count) { throw new NotSupportedException(); }
    }
}
