using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace UniversalSend.Models.Protocol
{
    public sealed class LocalSendPeer
    {
        public string Host { get; set; } = "";
        public int Port { get; set; } = ProtocolConstants.DefaultPort;
        public string Protocol { get; set; } = "http";
        public string Fingerprint { get; set; }
    }

    public sealed class LocalSendException : Exception
    {
        public const int NetworkErrorCode = -1;
        public const int InvalidResponseCode = -2;

        public int StatusCode { get; private set; }
        public string ServerMessage { get; private set; }

        public LocalSendException(int statusCode, string serverMessage, string message = null, Exception inner = null)
            : base(message ?? BuildMessage(statusCode, serverMessage), inner)
        {
            StatusCode = statusCode;
            ServerMessage = serverMessage ?? "";
        }

        private static string BuildMessage(int statusCode, string serverMessage)
        {
            if (statusCode == NetworkErrorCode)
                return "LocalSend network error" + (string.IsNullOrEmpty(serverMessage) ? "" : ": " + serverMessage);
            if (statusCode == InvalidResponseCode)
                return "Invalid LocalSend response" + (string.IsNullOrEmpty(serverMessage) ? "" : ": " + serverMessage);
            return "LocalSend HTTP " + statusCode + (string.IsNullOrEmpty(serverMessage) ? "" : ": " + serverMessage);
        }
    }

    /// <summary>Sender side of stable LocalSend v2.2 over HTTP(S) via HttpClient.</summary>
    public sealed class LocalSendV2Client : ILocalSendV2Client
    {
        private const int MaxResponseBodyBytes = 1024 * 1024;

        private readonly HttpClient _http;

        public LocalSendV2Client(HttpClient httpClient)
        {
            if (httpClient == null)
                throw new ArgumentNullException(nameof(httpClient));
            _http = httpClient;
        }

        public static LocalSendV2Client CreateDefault()
        {
            var handler = new HttpClientHandler { AllowAutoRedirect = false };
            var http = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
            return new LocalSendV2Client(http);
        }

        public async Task<DeviceInfoDto> RegisterAsync(LocalSendPeer peer, RegisterRequestDto localInfo,
            CancellationToken cancellationToken = default(CancellationToken))
        {
            if (localInfo == null)
                throw new ArgumentNullException(nameof(localInfo));
            var uri = BuildApiUri(peer.Protocol, peer.Host, peer.Port, "register", null);
            using (var request = CreateJsonPost(uri, localInfo))
            using (var response = await SendAsync(request, cancellationToken).ConfigureAwait(false))
            {
                if ((int)response.StatusCode != 200)
                    throw await ReadErrorAsync(response, cancellationToken).ConfigureAwait(false);
                return await ReadJsonAsync<DeviceInfoDto>(response, cancellationToken).ConfigureAwait(false);
            }
        }

        public async Task<DeviceInfoDto> GetInfoAsync(LocalSendPeer peer,
            CancellationToken cancellationToken = default(CancellationToken))
        {
            var uri = BuildApiUri(peer.Protocol, peer.Host, peer.Port, "info", null);
            using (var request = new HttpRequestMessage(HttpMethod.Get, uri))
            using (var response = await SendAsync(request, cancellationToken).ConfigureAwait(false))
            {
                if ((int)response.StatusCode != 200)
                    throw await ReadErrorAsync(response, cancellationToken).ConfigureAwait(false);
                return await ReadJsonAsync<DeviceInfoDto>(response, cancellationToken).ConfigureAwait(false);
            }
        }

        public async Task<PrepareUploadResponseDto> PrepareUploadAsync(LocalSendPeer peer,
            PrepareUploadRequestDto uploadRequest, string pin = null,
            CancellationToken cancellationToken = default(CancellationToken))
        {
            if (uploadRequest == null)
                throw new ArgumentNullException(nameof(uploadRequest));
            var query = pin == null
                ? null
                : new[]
                {
                    new KeyValuePair<string, string>("pin", pin),
                };
            var uri = BuildApiUri(peer.Protocol, peer.Host, peer.Port, "prepare-upload", query);
            using (var request = CreateJsonPost(uri, uploadRequest))
            using (var response = await SendAsync(request, cancellationToken).ConfigureAwait(false))
            {
                var status = (int)response.StatusCode;
                if (status == 204)
                    return null;
                if (status != 200)
                    throw await ReadErrorAsync(response, cancellationToken).ConfigureAwait(false);
                return await ReadJsonAsync<PrepareUploadResponseDto>(response, cancellationToken).ConfigureAwait(false);
            }
        }

        public async Task UploadAsync(LocalSendPeer peer, string sessionId, string fileId, string token,
            Stream content, long contentLength, IProgress<long> progress = null,
            CancellationToken cancellationToken = default(CancellationToken))
        {
            if (content == null)
                throw new ArgumentNullException(nameof(content));
            if (contentLength < 0)
                throw new ArgumentOutOfRangeException(nameof(contentLength));
            if (string.IsNullOrEmpty(sessionId) || string.IsNullOrEmpty(fileId) || string.IsNullOrEmpty(token))
                throw new ArgumentException("sessionId, fileId and token are required");

            var query = new[]
            {
                new KeyValuePair<string, string>("sessionId", sessionId),
                new KeyValuePair<string, string>("fileId", fileId),
                new KeyValuePair<string, string>("token", token),
            };
            var uri = BuildApiUri(peer.Protocol, peer.Host, peer.Port, "upload", query);
            using (var tracked = new ProgressReadStream(content, progress))
            using (var streamContent = new StreamContent(tracked))
            {
                streamContent.Headers.ContentLength = contentLength;
                streamContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
                using (var request = new HttpRequestMessage(HttpMethod.Post, uri) { Content = streamContent })
                using (var response = await SendAsync(request, cancellationToken).ConfigureAwait(false))
                {
                    if ((int)response.StatusCode != 200)
                        throw await ReadErrorAsync(response, cancellationToken).ConfigureAwait(false);
                }
            }
        }

        public async Task CancelAsync(LocalSendPeer peer, string sessionId,
            CancellationToken cancellationToken = default(CancellationToken))
        {
            if (string.IsNullOrEmpty(sessionId))
                throw new ArgumentException("sessionId is required", nameof(sessionId));
            var query = new[]
            {
                new KeyValuePair<string, string>("sessionId", sessionId),
            };
            var uri = BuildApiUri(peer.Protocol, peer.Host, peer.Port, "cancel", query);
            using (var request = new HttpRequestMessage(HttpMethod.Post, uri))
            using (var response = await SendAsync(request, cancellationToken).ConfigureAwait(false))
            {
                if ((int)response.StatusCode != 200)
                    throw await ReadErrorAsync(response, cancellationToken).ConfigureAwait(false);
            }
        }

        public static Uri BuildApiUri(string scheme, string host, int port, string relativePath,
            IEnumerable<KeyValuePair<string, string>> query)
        {
            if (!string.Equals(scheme, "http", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(scheme, "https", StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Only http and https are supported", nameof(scheme));
            if (string.IsNullOrWhiteSpace(host) || host.IndexOf("://", StringComparison.Ordinal) >= 0 ||
                host.IndexOfAny(new[] { '/', '\\', '?', '#', '@', ' ' }) >= 0)
                throw new ArgumentException("Invalid peer host", nameof(host));
            if (port <= 0 || port > 65535)
                throw new ArgumentOutOfRangeException(nameof(port));
            if (string.IsNullOrEmpty(relativePath))
                throw new ArgumentException("API path is required", nameof(relativePath));

            var authority = host.IndexOf(':') >= 0 && !host.StartsWith("[", StringComparison.Ordinal)
                ? "[" + host + "]"
                : host;
            var url = scheme.ToLowerInvariant() + "://" + authority + ":" + port + ProtocolConstants.ApiPrefix +
                      relativePath.TrimStart('/');
            var queryText = query == null ? "" : ProtocolHelpers.BuildQuery(query);
            if (queryText.Length > 0)
                url += "?" + queryText;
            return new Uri(url);
        }

        private static HttpRequestMessage CreateJsonPost(Uri uri, object body)
        {
            return new HttpRequestMessage(HttpMethod.Post, uri)
            {
                Content = new StringContent(ProtocolJson.Serialize(body), Encoding.UTF8, "application/json"),
            };
        }

        private async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            try
            {
                return await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex) when (ex is HttpRequestException || ex is OperationCanceledException)
            {
                throw new LocalSendException(LocalSendException.NetworkErrorCode, ex.Message, null, ex);
            }
        }

        private static async Task<T> ReadJsonAsync<T>(HttpResponseMessage response, CancellationToken cancellationToken)
        {
            var bytes = await ReadBoundedBodyAsync(response.Content, cancellationToken).ConfigureAwait(false);
            var body = Encoding.UTF8.GetString(bytes, 0, bytes.Length);
            try
            {
                var value = ProtocolJson.Deserialize<T>(body);
                if (value == null)
                    throw new LocalSendException(LocalSendException.InvalidResponseCode, "Empty response body");
                return value;
            }
            catch (LocalSendException)
            {
                throw;
            }
            catch (Exception ex)
            {
                throw new LocalSendException(LocalSendException.InvalidResponseCode, ex.Message, null, ex);
            }
        }

        private static async Task<LocalSendException> ReadErrorAsync(HttpResponseMessage response,
            CancellationToken cancellationToken)
        {
            string body = "";
            try
            {
                if (response.Content != null)
                {
                    var bytes = await ReadBoundedBodyAsync(response.Content, cancellationToken).ConfigureAwait(false);
                    body = Encoding.UTF8.GetString(bytes, 0, bytes.Length);
                }
            }
            catch
            {
                // Preserve the HTTP status even if reading the error body failed.
            }
            string message = null;
            if (!string.IsNullOrWhiteSpace(body))
            {
                try
                {
                    var error = ProtocolJson.Deserialize<ApiErrorDto>(body);
                    message = error == null ? null : error.Message;
                }
                catch
                {
                    message = body.Trim();
                }
            }
            if (string.IsNullOrWhiteSpace(message))
                message = response.ReasonPhrase ?? "";
            return new LocalSendException((int)response.StatusCode, message);
        }

        private static async Task<byte[]> ReadBoundedBodyAsync(HttpContent content, CancellationToken cancellationToken)
        {
            if (content == null)
                return Array.Empty<byte>();
            using (var source = await content.ReadAsStreamAsync().ConfigureAwait(false))
            using (var target = new MemoryStream())
            {
                var buffer = new byte[8192];
                while (true)
                {
                    var read = await source.ReadAsync(buffer, 0, buffer.Length, cancellationToken).ConfigureAwait(false);
                    if (read == 0)
                        break;
                    if (read > MaxResponseBodyBytes - target.Length)
                        throw new LocalSendException(LocalSendException.InvalidResponseCode, "Response body too large");
                    target.Write(buffer, 0, read);
                }
                return target.ToArray();
            }
        }

        private sealed class ProgressReadStream : Stream
        {
            private readonly Stream _inner;
            private readonly IProgress<long> _progress;
            private long _total;

            public ProgressReadStream(Stream inner, IProgress<long> progress)
            {
                _inner = inner;
                _progress = progress;
            }

            public override bool CanRead { get { return _inner.CanRead; } }
            public override bool CanSeek { get { return false; } }
            public override bool CanWrite { get { return false; } }
            public override long Length { get { throw new NotSupportedException(); } }
            public override long Position
            {
                get { throw new NotSupportedException(); }
                set { throw new NotSupportedException(); }
            }

            public override int Read(byte[] buffer, int offset, int count)
            {
                var read = _inner.Read(buffer, offset, count);
                Report(read);
                return read;
            }

            public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            {
                var read = await _inner.ReadAsync(buffer, offset, count, cancellationToken).ConfigureAwait(false);
                Report(read);
                return read;
            }

            private void Report(int read)
            {
                if (read <= 0 || _progress == null)
                    return;
                _total += read;
                _progress.Report(_total);
            }

            public override void Flush() { }
            public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
            public override void SetLength(long value) { throw new NotSupportedException(); }
            public override void Write(byte[] buffer, int offset, int count) { throw new NotSupportedException(); }

            protected override void Dispose(bool disposing)
            {
                // The caller owns the source stream; StreamContent must not close it here.
                base.Dispose(disposing);
            }
        }
    }
}
