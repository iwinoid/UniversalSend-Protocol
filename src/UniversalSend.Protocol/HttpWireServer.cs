using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace UniversalSend.Models.Protocol
{
    public delegate Task<HttpWireResponse> HttpWireHandler(HttpWireRequest request, CancellationToken cancellationToken);

    /// <summary>
    /// Small in-repo HTTP/1.1 server for the fixed LocalSend routes. It always closes
    /// the connection after one request and streams request bodies without buffering
    /// whole uploads. Can optionally layer TLS/mTLS over the same connection loop.
    /// </summary>
    public sealed class HttpWireServer : IDisposable
    {
        private const int DrainTimeoutMs = 500;
        private const int MaxDrainBytes = 1024 * 1024;

        private readonly HttpWireHandler _handler;
        private readonly IPAddress _bindAddress;
        private readonly int _requestedPort;
        private readonly int _maxHeaderBytes;
        private readonly X509Certificate2 _tlsCertificate;
        private readonly SemaphoreSlim _connectionSlots;
        private readonly ConnectionLimiter _connectionLimiter;
        private readonly object _connectionsGate = new object();
        private readonly HashSet<TcpClient> _clients = new HashSet<TcpClient>();
        private readonly List<Task> _connectionTasks = new List<Task>();
        private TcpListener _listener;
        private CancellationTokenSource _cts;
        private Task _acceptLoop;

        public HttpWireServer(HttpWireHandler handler, IPAddress bindAddress = null,
            int port = ProtocolConstants.DefaultPort, int maxConnections = 64, int maxHeaderBytes = 32768,
            int maxConnectionsPerIp = 8,
            X509Certificate2 tlsCertificate = null)
        {
            if (handler == null) throw new ArgumentNullException(nameof(handler));
            if (maxConnections <= 0) throw new ArgumentOutOfRangeException(nameof(maxConnections));
            if (maxHeaderBytes < 256) throw new ArgumentOutOfRangeException(nameof(maxHeaderBytes));
            if (maxConnectionsPerIp <= 0) throw new ArgumentOutOfRangeException(nameof(maxConnectionsPerIp));
            _handler = handler;
            _bindAddress = bindAddress ?? IPAddress.Any;
            _requestedPort = port;
            _maxHeaderBytes = maxHeaderBytes;
            _tlsCertificate = tlsCertificate;
            _connectionSlots = new SemaphoreSlim(maxConnections, maxConnections);
            _connectionLimiter = new ConnectionLimiter(maxConnections, maxConnectionsPerIp);
        }

        public int Port { get; private set; }
        public bool IsRunning { get; private set; }

        public void Start()
        {
            if (IsRunning)
                throw new InvalidOperationException("Server is already running.");
            _cts = new CancellationTokenSource();
            _listener = new TcpListener(_bindAddress, _requestedPort);
            _listener.Start();
            try
            {
                var endpoint = (IPEndPoint)_listener.LocalEndpoint;
                Port = endpoint.Port;
            }
            catch
            {
                Port = _requestedPort;
            }
            IsRunning = true;
            _acceptLoop = AcceptLoopAsync(_cts.Token);
        }

        public async Task StopAsync()
        {
            var listener = _listener;
            var cts = _cts;
            var loop = _acceptLoop;
            if (listener == null)
            {
                IsRunning = false;
                return;
            }
            IsRunning = false;
            try { if (cts != null) cts.Cancel(); } catch { }
            try { listener.Stop(); } catch { }

            // Stop accepting first so no task can be added after the snapshot below.
            if (loop != null)
            {
                try { await loop.ConfigureAwait(false); } catch { }
            }
            TcpClient[] clients;
            Task[] tasks;
            lock (_connectionsGate)
            {
                clients = _clients.ToArray();
                tasks = _connectionTasks.ToArray();
            }
            foreach (var client in clients)
            {
                try { client.Dispose(); } catch { }
            }
            if (tasks.Length > 0)
            {
                try { await Task.WhenAll(tasks).ConfigureAwait(false); } catch { }
            }
            _listener = null;
            _acceptLoop = null;
            _cts = null;
            if (cts != null) cts.Dispose();
        }

        public void Dispose()
        {
            try { StopAsync().GetAwaiter().GetResult(); } catch { }
        }

        private async Task AcceptLoopAsync(CancellationToken cancellationToken)
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    await _connectionSlots.WaitAsync(cancellationToken).ConfigureAwait(false);
                    client = await _listener.AcceptTcpClientAsync().ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (SocketException)
                {
                    if (cancellationToken.IsCancellationRequested)
                        break;
                    _connectionSlots.Release();
                    continue;
                }

                var remoteAddress = (client.Client.RemoteEndPoint as IPEndPoint)?.Address;
                var lease = _connectionLimiter.TryAcquire(remoteAddress);
                if (lease == null)
                {
                    try { client.Dispose(); } catch { }
                    _connectionSlots.Release();
                    continue;
                }
                lock (_connectionsGate)
                {
                    _clients.Add(client);
                }
                var task = Task.Run(() => RunConnectionAsync(client, lease, cancellationToken));
                lock (_connectionsGate)
                {
                    _connectionTasks.Add(task);
                }
                _ = task.ContinueWith(completed =>
                {
                    lock (_connectionsGate)
                    {
                        _connectionTasks.Remove(completed);
                    }
                }, TaskScheduler.Default);
            }
        }

        private async Task RunConnectionAsync(TcpClient client, ConnectionLimiter.ConnectionLease lease,
            CancellationToken cancellationToken)
        {
            try
            {
                using (client)
                {
                    Stream stream;
                    string peerCertificateFingerprint = null;
                    var networkStream = client.GetStream();
                    if (_tlsCertificate == null)
                    {
                        stream = networkStream;
                    }
                    else
                    {
                        var sslStream = new SslStream(networkStream, false, ValidateClientCertificate);
                        try
                        {
                            await sslStream.AuthenticateAsServerAsync(_tlsCertificate, true,
                                SslProtocols.Tls12, false).ConfigureAwait(false);
                        }
                        catch (AuthenticationException) { sslStream.Dispose(); return; }
                        catch (IOException) { sslStream.Dispose(); return; }
                        catch (OperationCanceledException) { sslStream.Dispose(); return; }
                        catch (ObjectDisposedException) { sslStream.Dispose(); return; }
                        catch (SocketException) { sslStream.Dispose(); return; }
                        stream = sslStream;
                        peerCertificateFingerprint = GetCertificateFingerprint(sslStream.RemoteCertificate);
                    }
                    using (stream)
                    {
                        HttpWireRequest request;
                        var endpoint = client.Client.RemoteEndPoint as IPEndPoint;
                        var peer = endpoint == null ? "" : NormalizeAddress(endpoint.Address);
                        var input = new HttpBufferedInput(stream);
                        try
                        {
                            request = await ReadRequestAsync(stream, input, peer, peerCertificateFingerprint,
                                _tlsCertificate != null, cancellationToken).ConfigureAwait(false);
                        }
                        catch (HttpWireException ex)
                        {
                            await TryWriteErrorAsync(stream, ex.StatusCode, ex.Message, cancellationToken).ConfigureAwait(false);
                            return;
                        }
                        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                        {
                            return;
                        }
                        catch (IOException)
                        {
                            return;
                        }

                        if (request == null)
                            return;

                        HttpWireResponse response;
                        try
                        {
                            response = await _handler(request, cancellationToken).ConfigureAwait(false);
                        }
                        catch (HttpWireException ex)
                        {
                            response = HttpWireResponse.Error(ex.StatusCode, ex.Message);
                        }
                        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                        {
                            return;
                        }
                        catch (Exception)
                        {
                            response = HttpWireResponse.Error(500, "Internal server error");
                        }
                        if (response == null)
                            response = HttpWireResponse.Error(500, "Internal server error");

                        try
                        {
                            await WriteResponseAsync(stream, response, cancellationToken).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException) { }
                        catch (IOException) { }
                        catch (ObjectDisposedException) { }

                        await DrainBeforeCloseAsync(request, cancellationToken).ConfigureAwait(false);
                    }
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
            catch (IOException) { }
            catch (SocketException) { }
            finally
            {
                lock (_connectionsGate)
                {
                    _clients.Remove(client);
                }
                try { client.Dispose(); } catch { }
                lease.Dispose();
                _connectionSlots.Release();
            }
        }

        private static bool ValidateClientCertificate(object sender, X509Certificate certificate, X509Chain chain,
            SslPolicyErrors sslPolicyErrors)
        {
            if (certificate == null)
                return false;
            // Peers use self-signed certificates without SANs; identity is pinned by SHA-256 fingerprint.
            var allowedErrors = SslPolicyErrors.RemoteCertificateChainErrors | SslPolicyErrors.RemoteCertificateNameMismatch;
            if ((sslPolicyErrors & ~allowedErrors) != SslPolicyErrors.None)
                return false;
            try
            {
                var x509 = certificate as X509Certificate2;
                var ownsCertificate = x509 == null;
                if (x509 == null)
                    x509 = new X509Certificate2(certificate.Export(X509ContentType.Cert));
                var now = DateTime.UtcNow;
                try
                {
                    return now >= x509.NotBefore.ToUniversalTime() && now <= x509.NotAfter.ToUniversalTime();
                }
                finally
                {
                    if (ownsCertificate)
                        x509.Dispose();
                }
            }
            catch
            {
                return false;
            }
        }

        private static string GetCertificateFingerprint(X509Certificate certificate)
        {
            if (certificate == null)
                return null;
            X509Certificate2 x509 = null;
            var ownsCertificate = false;
            try
            {
                x509 = certificate as X509Certificate2;
                if (x509 == null)
                {
                    x509 = new X509Certificate2(certificate.Export(X509ContentType.Cert));
                    ownsCertificate = true;
                }
                return ProtocolCrypto.CertificateFingerprint(x509.RawData);
            }
            catch
            {
                return null;
            }
            finally
            {
                if (ownsCertificate && x509 != null)
                    x509.Dispose();
            }
        }

        private async Task<HttpWireRequest> ReadRequestAsync(Stream stream, HttpBufferedInput input,
            string peer, string peerCertificateFingerprint, bool isTls, CancellationToken cancellationToken)
        {
            var headerBytes = await input.ReadHeaderBlockAsync(_maxHeaderBytes, cancellationToken).ConfigureAwait(false);
            if (headerBytes == null)
                return null;

            var text = Encoding.ASCII.GetString(headerBytes);
            var lines = text.Split(new[] { "\r\n" }, StringSplitOptions.None);
            if (lines.Length == 0 || lines[0].Length == 0)
                throw new HttpWireException(400, "Malformed request line");
            var requestLine = lines[0].Split(' ');
            if (requestLine.Length != 3 || requestLine[0].Length == 0 ||
                requestLine[1].Length == 0 || !requestLine[1].StartsWith("/", StringComparison.Ordinal) ||
                !requestLine[2].StartsWith("HTTP/1.", StringComparison.Ordinal))
                throw new HttpWireException(400, "Malformed request line");
            if (requestLine[1].Length > 8192)
                throw new HttpWireException(414, "URI too long");

            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (var i = 1; i < lines.Length; i++)
            {
                var line = lines[i];
                if (line.Length == 0)
                    break;
                if (line[0] == ' ' || line[0] == '\t')
                    throw new HttpWireException(400, "Obsolete folded header");
                var colon = line.IndexOf(':');
                if (colon <= 0)
                    throw new HttpWireException(400, "Malformed header");
                var name = line.Substring(0, colon).Trim();
                var value = line.Substring(colon + 1).Trim(' ', '\t');
                if (name.Length == 0 || !IsToken(name))
                    throw new HttpWireException(400, "Malformed header name");
                string existing;
                if (headers.TryGetValue(name, out existing))
                {
                    if (string.Equals(name, "content-length", StringComparison.OrdinalIgnoreCase))
                    {
                        if (!string.Equals(existing.Trim(), value, StringComparison.Ordinal))
                            throw new HttpWireException(400, "Conflicting Content-Length");
                    }
                    else if (string.Equals(name, "transfer-encoding", StringComparison.OrdinalIgnoreCase))
                    {
                        headers[name] = existing + "," + value;
                    }
                    else
                    {
                        headers[name] = existing + ", " + value;
                    }
                }
                else
                {
                    headers[name] = value;
                }
            }

            var target = requestLine[1];
            var path = target;
            string queryText = "";
            var question = target.IndexOf('?');
            if (question >= 0)
            {
                path = target.Substring(0, question);
                queryText = target.Substring(question + 1);
            }
            var query = ParseQuery(queryText);

            bool chunked = false;
            long contentLength = 0;
            string transferEncoding;
            string contentLengthText;
            if (headers.TryGetValue("transfer-encoding", out transferEncoding))
            {
                if (!string.Equals(transferEncoding.Trim(), "chunked", StringComparison.OrdinalIgnoreCase))
                    throw new HttpWireException(400, "Unsupported Transfer-Encoding");
                if (headers.ContainsKey("content-length"))
                    throw new HttpWireException(400, "Conflicting body framing");
                chunked = true;
            }
            else if (headers.TryGetValue("content-length", out contentLengthText))
            {
                contentLengthText = contentLengthText.Trim();
                if (contentLengthText.Length == 0 || contentLengthText.Any(c => c < '0' || c > '9') ||
                    !long.TryParse(contentLengthText, NumberStyles.None, CultureInfo.InvariantCulture, out contentLength))
                    throw new HttpWireException(400, "Invalid Content-Length");
            }

            HttpBodyStream bodyStream = chunked
                ? (HttpBodyStream)new ChunkedBodyStream(input)
                : new FixedLengthBodyStream(input, contentLength);
            var request = new HttpWireRequest
            {
                Method = requestLine[0],
                Path = path,
                PeerAddress = peer,
                IsTls = isTls,
                PeerCertificateFingerprint = peerCertificateFingerprint,
                Query = query,
                Body = new HttpRequestBody(bodyStream, chunked ? (long?)null : contentLength),
            };

            string expect;
            if (headers.TryGetValue("expect", out expect))
            {
                if (!string.Equals(expect.Trim(), "100-continue", StringComparison.OrdinalIgnoreCase))
                    throw new HttpWireException(417, "Unsupported Expect header");
                if (chunked || contentLength > 0)
                    await WriteAllAsync(stream, Encoding.ASCII.GetBytes("HTTP/1.1 100 Continue\r\n\r\n"), cancellationToken)
                        .ConfigureAwait(false);
            }
            return request;
        }

        private static Dictionary<string, string> ParseQuery(string queryText)
        {
            var result = new Dictionary<string, string>(StringComparer.Ordinal);
            if (string.IsNullOrEmpty(queryText))
                return result;
            foreach (var part in queryText.Split('&'))
            {
                if (part.Length == 0)
                    continue;
                var equals = part.IndexOf('=');
                var rawKey = equals >= 0 ? part.Substring(0, equals) : part;
                var rawValue = equals >= 0 ? part.Substring(equals + 1) : "";
                try
                {
                    var key = Uri.UnescapeDataString(rawKey.Replace('+', ' '));
                    var value = Uri.UnescapeDataString(rawValue.Replace('+', ' '));
                    result[key] = value;
                }
                catch (UriFormatException)
                {
                    throw new HttpWireException(400, "Invalid query string");
                }
            }
            return result;
        }

        private async Task TryWriteErrorAsync(Stream stream, int statusCode, string message,
            CancellationToken cancellationToken)
        {
            try
            {
                await WriteResponseAsync(stream, HttpWireResponse.Error(statusCode, message), cancellationToken)
                    .ConfigureAwait(false);
            }
            catch { }
        }

        private static async Task WriteResponseAsync(Stream stream, HttpWireResponse response,
            CancellationToken cancellationToken)
        {
            var body = response.Body ?? Array.Empty<byte>();
            var hasStream = response.StreamFactory != null && response.ContentLength >= 0;
            var contentLength = hasStream ? response.ContentLength : body.Length;
            var builder = new StringBuilder();
            builder.Append("HTTP/1.1 ").Append(response.StatusCode).Append(' ')
                .Append(response.GetReasonPhrase()).Append("\r\n");
            builder.Append("Connection: close\r\n");
            if (!string.IsNullOrEmpty(response.ContentType))
                builder.Append("Content-Type: ").Append(response.ContentType).Append("\r\n");
            builder.Append("Content-Length: ").Append(contentLength).Append("\r\n");
            foreach (var header in response.Headers)
            {
                if (string.Equals(header.Key, "Content-Length", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(header.Key, "Connection", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(header.Key, "Content-Type", StringComparison.OrdinalIgnoreCase))
                    continue;
                var value = (header.Value ?? "").Replace("\r", "").Replace("\n", "");
                builder.Append(header.Key).Append(": ").Append(value).Append("\r\n");
            }
            builder.Append("\r\n");
            await WriteAllAsync(stream, Encoding.ASCII.GetBytes(builder.ToString()), cancellationToken).ConfigureAwait(false);
            if (hasStream)
            {
                using (var source = response.StreamFactory())
                {
                    var buffer = new byte[81920];
                    long remaining = contentLength;
                    while (remaining > 0)
                    {
                        var read = await source.ReadAsync(buffer, 0,
                            (int)Math.Min(buffer.Length, remaining), cancellationToken).ConfigureAwait(false);
                        if (read <= 0)
                            break;
                        await stream.WriteAsync(buffer, 0, read, cancellationToken).ConfigureAwait(false);
                        remaining -= read;
                    }
                }
            }
            else if (body.Length > 0)
                await WriteAllAsync(stream, body, cancellationToken).ConfigureAwait(false);
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }

        private static async Task WriteAllAsync(Stream stream, byte[] bytes, CancellationToken cancellationToken)
        {
            await stream.WriteAsync(bytes, 0, bytes.Length, cancellationToken).ConfigureAwait(false);
        }

        private static async Task DrainBeforeCloseAsync(HttpWireRequest request, CancellationToken cancellationToken)
        {
            if (request == null || request.Body == null || request.Body.IsComplete)
                return;
            using (var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                cts.CancelAfter(DrainTimeoutMs);
                try
                {
                    var buffer = new byte[8192];
                    long total = 0;
                    while (total < MaxDrainBytes)
                    {
                        var read = await request.Body.Stream.ReadAsync(buffer, 0, buffer.Length, cts.Token).ConfigureAwait(false);
                        if (read == 0)
                            break;
                        total += read;
                    }
                }
                catch { }
            }
        }

        private static string NormalizeAddress(IPAddress address)
        {
            if (address.IsIPv4MappedToIPv6)
                address = address.MapToIPv4();
            return address.ToString();
        }

        private static bool IsToken(string value)
        {
            foreach (var c in value)
            {
                if (c <= 32 || c >= 127 || "()<>@,;:\\\"/[]?={}".IndexOf(c) >= 0)
                    return false;
            }
            return true;
        }

        private static bool IsHexDigit(char value)
        {
            return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f') || (value >= 'A' && value <= 'F');
        }

        private sealed class HttpBufferedInput
        {
            private readonly Stream _stream;
            private readonly byte[] _buffer = new byte[8192];
            private int _start;
            private int _end;

            public HttpBufferedInput(Stream stream)
            {
                _stream = stream;
            }

            public async Task<int> ReadAsync(byte[] destination, int offset, int count, CancellationToken cancellationToken)
            {
                if (count == 0)
                    return 0;
                if (_start < _end)
                {
                    var available = _end - _start;
                    var take = Math.Min(count, available);
                    Buffer.BlockCopy(_buffer, _start, destination, offset, take);
                    _start += take;
                    return take;
                }
                return await _stream.ReadAsync(destination, offset, count, cancellationToken).ConfigureAwait(false);
            }

            private async Task<int> ReadByteAsync(CancellationToken cancellationToken)
            {
                if (_start >= _end)
                {
                    _start = 0;
                    _end = await _stream.ReadAsync(_buffer, 0, _buffer.Length, cancellationToken).ConfigureAwait(false);
                    if (_end == 0)
                        return -1;
                }
                return _buffer[_start++];
            }

            public async Task<byte[]> ReadHeaderBlockAsync(int maxBytes, CancellationToken cancellationToken)
            {
                using (var collected = new MemoryStream())
                {
                    var last1 = 0;
                    var last2 = 0;
                    var last3 = 0;
                    var last4 = 0;
                    while (true)
                    {
                        var value = await ReadByteAsync(cancellationToken).ConfigureAwait(false);
                        if (value < 0)
                        {
                            if (collected.Length == 0)
                                return null;
                            throw new HttpWireException(400, "Incomplete HTTP headers");
                        }
                        collected.WriteByte((byte)value);
                        last1 = last2;
                        last2 = last3;
                        last3 = last4;
                        last4 = (byte)value;
                        if (collected.Length > maxBytes)
                            throw new HttpWireException(431, "Request headers too large");
                        if (collected.Length >= 4 && last1 == 13 && last2 == 10 && last3 == 13 && last4 == 10)
                            return collected.ToArray();
                    }
                }
            }

            public async Task<string> ReadLineAsync(int maxBytes, CancellationToken cancellationToken)
            {
                using (var collected = new MemoryStream())
                {
                    while (true)
                    {
                        var value = await ReadByteAsync(cancellationToken).ConfigureAwait(false);
                        if (value < 0)
                            throw new HttpWireException(400, "Incomplete request body");
                        if (value == '\n')
                        {
                            var bytes = collected.ToArray();
                            if (bytes.Length == 0 || bytes[bytes.Length - 1] != '\r')
                                throw new HttpWireException(400, "Invalid chunk framing");
                            return Encoding.ASCII.GetString(bytes, 0, bytes.Length - 1);
                        }
                        if (collected.Length >= maxBytes)
                            throw new HttpWireException(400, "Invalid chunk framing");
                        collected.WriteByte((byte)value);
                    }
                }
            }
        }

        private sealed class FixedLengthBodyStream : HttpBodyStream
        {
            private readonly HttpBufferedInput _input;
            private long _remaining;

            public FixedLengthBodyStream(HttpBufferedInput input, long length)
            {
                _input = input;
                _remaining = length;
            }

            public override bool CanRead { get { return true; } }
            public override bool IsComplete { get { return _remaining == 0; } }

            public override async Task<int> ReadAsync(byte[] buffer, int offset, int count,
                CancellationToken cancellationToken)
            {
                if (_remaining == 0)
                    return 0;
                var requested = (int)Math.Min(count, _remaining);
                var read = await _input.ReadAsync(buffer, offset, requested, cancellationToken).ConfigureAwait(false);
                if (read == 0)
                    throw new HttpWireException(400, "Incomplete request body");
                _remaining -= read;
                return read;
            }

            public override int Read(byte[] buffer, int offset, int count)
            {
                return ReadAsync(buffer, offset, count, CancellationToken.None).GetAwaiter().GetResult();
            }
        }

        private sealed class ChunkedBodyStream : HttpBodyStream
        {
            private enum State { SizeLine, ChunkData, ChunkCrlf, Trailers, Done }
            private readonly HttpBufferedInput _input;
            private State _state = State.SizeLine;
            private long _remaining;
            private int _trailerBytes;

            public ChunkedBodyStream(HttpBufferedInput input)
            {
                _input = input;
            }

            public override bool CanRead { get { return true; } }
            public override bool IsComplete { get { return _state == State.Done; } }

            public override async Task<int> ReadAsync(byte[] buffer, int offset, int count,
                CancellationToken cancellationToken)
            {
                while (true)
                {
                    if (_state == State.Done)
                        return 0;
                    if (_state == State.SizeLine)
                    {
                        var line = await _input.ReadLineAsync(4096, cancellationToken).ConfigureAwait(false);
                        var semicolon = line.IndexOf(';');
                        var hex = (semicolon >= 0 ? line.Substring(0, semicolon) : line).Trim();
                        if (hex.Length == 0 || hex.Length > 15 || hex.Any(c => !IsHexDigit(c)))
                            throw new HttpWireException(400, "Invalid chunk size");
                        _remaining = long.Parse(hex, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
                        if (_remaining == 0)
                        {
                            _state = State.Trailers;
                        }
                        else
                        {
                            _state = State.ChunkData;
                        }
                    }
                    else if (_state == State.ChunkData)
                    {
                        if (count == 0)
                            return 0;
                        if (_remaining == 0)
                        {
                            _state = State.ChunkCrlf;
                            continue;
                        }
                        var requested = (int)Math.Min(count, _remaining);
                        var read = await _input.ReadAsync(buffer, offset, requested, cancellationToken).ConfigureAwait(false);
                        if (read == 0)
                            throw new HttpWireException(400, "Incomplete request body");
                        _remaining -= read;
                        return read;
                    }
                    else if (_state == State.ChunkCrlf)
                    {
                        var line = await _input.ReadLineAsync(2, cancellationToken).ConfigureAwait(false);
                        if (line.Length != 0)
                            throw new HttpWireException(400, "Invalid chunk framing");
                        _state = State.SizeLine;
                    }
                    else if (_state == State.Trailers)
                    {
                        var line = await _input.ReadLineAsync(4096, cancellationToken).ConfigureAwait(false);
                        _trailerBytes += line.Length + 2;
                        if (_trailerBytes > 16384)
                            throw new HttpWireException(400, "Chunk trailers too large");
                        if (line.Length == 0)
                            _state = State.Done;
                    }
                }
            }

            public override int Read(byte[] buffer, int offset, int count)
            {
                return ReadAsync(buffer, offset, count, CancellationToken.None).GetAwaiter().GetResult();
            }
        }
    }
}
