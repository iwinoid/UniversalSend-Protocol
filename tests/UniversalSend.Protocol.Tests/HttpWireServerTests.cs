using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using UniversalSend.Models.Protocol;

namespace UniversalSend.Protocol.Tests;

public class HttpWireServerTests
{
    private const string InfoPath = "/api/localsend/v2/info";

    [Fact]
    public async Task Get_request_is_parsed_and_json_response_has_content_length()
    {
        HttpWireRequest seen = null;
        var server = new HttpWireServer((request, _) =>
        {
            seen = request;
            return Task.FromResult(HttpWireResponse.Json(200, new { message = "{\"ok\":true}" }));
        }, IPAddress.Loopback, 0);
        server.Start();
        try
        {
            using var http = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{server.Port}") };
            using var response = await http.GetAsync(InfoPath);
            var body = await response.Content.ReadAsStringAsync();

            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);
            Assert.Equal("{\"message\":\"{\\\"ok\\\":true}\"}", body);
            Assert.Equal("GET", seen.Method);
            Assert.Equal(InfoPath, seen.Path);
            Assert.Equal("127.0.0.1", seen.PeerAddress);
            Assert.Equal(0, seen.Body.Length);
        }
        finally { await server.StopAsync(); }
    }

    [Fact]
    public async Task Query_parameters_are_percent_decoded_and_plus_becomes_space()
    {
        Dictionary<string, string> query = null;
        var server = new HttpWireServer((request, _) =>
        {
            query = request.Query;
            return Task.FromResult(HttpWireResponse.Empty(204));
        }, IPAddress.Loopback, 0);
        server.Start();
        try
        {
            using var raw = await RawClient.ConnectAsync(server.Port);
            await raw.WriteLineAsync("GET /api/localsend/v2/info?pin=a+b%2Bc&x=%E6%96%87&empty= HTTP/1.1");
            await raw.WriteLineAsync("Host: 127.0.0.1");
            await raw.WriteLineAsync("");
            var response = await raw.ReadToEndAsync();

            Assert.StartsWith("HTTP/1.1 204 No Content\r\n", response);
            Assert.Equal("a b+c", query["pin"]);
            Assert.Equal("文", query["x"]);
            Assert.Equal("", query["empty"]);
        }
        finally { await server.StopAsync(); }
    }

    [Fact]
    public async Task Post_json_body_is_read_and_limit_violation_is_413()
    {
        const int limit = 8;
        var server = new HttpWireServer(async (request, _) =>
        {
            var bytes = await request.Body.ReadAllBytesAsync(limit);
            return HttpWireResponse.Json(200, new { length = bytes.Length });
        }, IPAddress.Loopback, 0);
        server.Start();
        try
        {
            using var http = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{server.Port}") };
            using var small = await http.PostAsync(InfoPath, new StringContent("1234", Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.OK, small.StatusCode);
            Assert.Contains("\"length\":4", await small.Content.ReadAsStringAsync());

            using var large = await http.PostAsync(InfoPath, new StringContent("123456789", Encoding.UTF8, "application/json"));
            Assert.Equal((HttpStatusCode)413, large.StatusCode);
            Assert.Contains("Payload too large", await large.Content.ReadAsStringAsync());
        }
        finally { await server.StopAsync(); }
    }

    [Fact]
    public async Task Upload_with_content_length_is_read_in_handler_sized_chunks_and_copies_all_bytes()
    {
        var data = new byte[300_000];
        for (var i = 0; i < data.Length; i++) data[i] = (byte)(i % 251);
        long? declaredLength = null;
        var maxSeenChunk = 0;
        byte[] received = null;
        var server = new HttpWireServer(async (request, _) =>
        {
            declaredLength = request.Body.Length;
            using var target = new MemoryStream();
            var buffer = new byte[16_384];
            while (true)
            {
                var read = await request.Body.Stream.ReadAsync(buffer, 0, buffer.Length);
                if (read == 0) break;
                maxSeenChunk = Math.Max(maxSeenChunk, read);
                target.Write(buffer, 0, read);
            }
            received = target.ToArray();
            return HttpWireResponse.Json(200, new { length = received.Length });
        }, IPAddress.Loopback, 0);
        server.Start();
        try
        {
            using var http = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{server.Port}") };
            using var response = await http.PostAsync(InfoPath, new ByteArrayContent(data));

            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Equal(data.Length, declaredLength);
            Assert.True(maxSeenChunk <= 16_384);
            Assert.True(received!.SequenceEqual(data));
        }
        finally { await server.StopAsync(); }
    }

    [Fact]
    public async Task Upload_body_is_streamed_before_client_finishes_sending()
    {
        var firstChunkSeen = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        byte[] received = null;
        var server = new HttpWireServer(async (request, _) =>
        {
            using var target = new MemoryStream();
            var buffer = new byte[5];
            var total = 0;
            while (total < 10)
            {
                var read = await request.Body.Stream.ReadAsync(buffer, 0, 5);
                if (read == 0) break;
                target.Write(buffer, 0, read);
                total += read;
                if (total >= 5)
                    firstChunkSeen.TrySetResult(true);
            }
            received = target.ToArray();
            return HttpWireResponse.Empty(200);
        }, IPAddress.Loopback, 0);
        server.Start();
        try
        {
            using var raw = await RawClient.ConnectAsync(server.Port);
            await raw.WriteLineAsync("POST /api/localsend/v2/upload HTTP/1.1");
            await raw.WriteLineAsync("Host: 127.0.0.1");
            await raw.WriteLineAsync("Content-Length: 10");
            await raw.WriteLineAsync("");
            await raw.WriteRawAsync("hello");

            await firstChunkSeen.Task.WaitAsync(TimeSpan.FromSeconds(5));
            await raw.WriteRawAsync("world");
            var response = await raw.ReadToEndAsync();

            Assert.StartsWith("HTTP/1.1 200 OK\r\n", response);
            Assert.Equal("helloworld", Encoding.UTF8.GetString(received));
        }
        finally { await server.StopAsync(); }
    }

    [Fact]
    public async Task Chunked_request_body_is_decoded_including_extensions_and_trailers()
    {
        string text = null;
        var server = new HttpWireServer(async (request, _) =>
        {
            Assert.Null(request.Body.Length);
            text = await request.Body.ReadStringAsync(1024);
            return HttpWireResponse.Json(200, new { length = text.Length });
        }, IPAddress.Loopback, 0);
        server.Start();
        try
        {
            using var raw = await RawClient.ConnectAsync(server.Port);
            await raw.WriteLineAsync("POST /api/localsend/v2/upload HTTP/1.1");
            await raw.WriteLineAsync("Host: 127.0.0.1");
            await raw.WriteLineAsync("Transfer-Encoding: chunked");
            await raw.WriteLineAsync("");
            await raw.WriteRawAsync("5;foo=bar\r\nhello\r\n");
            await raw.WriteRawAsync("6\r\n world\r\n");
            await raw.WriteRawAsync("0\r\nX-Trailer: yes\r\n\r\n");
            var response = await raw.ReadToEndAsync();

            Assert.StartsWith("HTTP/1.1 200 OK\r\n", response);
            Assert.Equal("hello world", text);
            Assert.Contains("\"length\":11", response);
        }
        finally { await server.StopAsync(); }
    }

    [Fact]
    public async Task Expect_100_continue_is_sent_before_reading_the_body()
    {
        string result = null;
        var server = new HttpWireServer(async (request, _) =>
        {
            result = await request.Body.ReadStringAsync(100);
            return HttpWireResponse.Empty(200);
        }, IPAddress.Loopback, 0);
        server.Start();
        try
        {
            using var raw = await RawClient.ConnectAsync(server.Port);
            await raw.WriteLineAsync("POST /api/localsend/v2/upload HTTP/1.1");
            await raw.WriteLineAsync("Host: 127.0.0.1");
            await raw.WriteLineAsync("Content-Length: 5");
            await raw.WriteLineAsync("Expect: 100-continue");
            await raw.WriteLineAsync("");
            var interim = await raw.ReadLineAsync();
            Assert.Equal("HTTP/1.1 100 Continue", interim.TrimEnd('\r', '\n'));
            Assert.Equal("", (await raw.ReadLineAsync()).TrimEnd('\r', '\n'));
            await raw.WriteRawAsync("hello");
            var response = await raw.ReadToEndAsync();
            Assert.StartsWith("HTTP/1.1 200 OK\r\n", response);
            Assert.Equal("hello", result);
        }
        finally { await server.StopAsync(); }
    }

    [Fact]
    public async Task Malformed_request_line_and_oversized_headers_return_400_and_431()
    {
        var server = new HttpWireServer((request, _) => Task.FromResult(HttpWireResponse.Empty(200)), IPAddress.Loopback, 0, maxHeaderBytes: 512);
        server.Start();
        try
        {
            using var raw = await RawClient.ConnectAsync(server.Port);
            await raw.WriteLineAsync("NOT AN HTTP REQUEST");
            await raw.WriteLineAsync("");
            var malformed = await raw.ReadToEndAsync();
            Assert.StartsWith("HTTP/1.1 400 Bad Request\r\n", malformed);
            Assert.Contains("Content-Length:", malformed);

            using var raw2 = await RawClient.ConnectAsync(server.Port);
            await raw2.WriteRawAsync("GET / HTTP/1.1\r\nX-Long: " + new string('a', 600) + "\r\n\r\n");
            var tooLarge = await raw2.ReadToEndAsync();
            Assert.StartsWith("HTTP/1.1 431 ", tooLarge);
        }
        finally { await server.StopAsync(); }
    }

    [Fact]
    public async Task Handler_exception_becomes_generic_500_without_leaking_details()
    {
        var server = new HttpWireServer((request, _) => throw new InvalidOperationException("secret internal detail"), IPAddress.Loopback, 0);
        server.Start();
        try
        {
            using var raw = await RawClient.ConnectAsync(server.Port);
            await raw.WriteLineAsync("GET /api/localsend/v2/info HTTP/1.1");
            await raw.WriteLineAsync("Host: 127.0.0.1");
            await raw.WriteLineAsync("");
            var response = await raw.ReadToEndAsync();
            Assert.StartsWith("HTTP/1.1 500 Internal Server Error\r\n", response);
            Assert.Contains("Internal server error", response);
            Assert.DoesNotContain("secret internal detail", response);
        }
        finally { await server.StopAsync(); }
    }

    [Fact]
    public async Task Concurrent_requests_enter_handler_in_parallel()
    {
        var entered = 0;
        var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var server = new HttpWireServer(async (request, _) =>
        {
            if (Interlocked.Increment(ref entered) == 2)
                gate.TrySetResult(true);
            await gate.Task.WaitAsync(TimeSpan.FromSeconds(5));
            return HttpWireResponse.Empty(200);
        }, IPAddress.Loopback, 0);
        server.Start();
        try
        {
            using var http = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{server.Port}") };
            var first = http.GetAsync(InfoPath);
            var second = http.GetAsync(InfoPath);
            var responses = await Task.WhenAll(first, second).WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(2, entered);
            Assert.All(responses, r => Assert.Equal(HttpStatusCode.OK, r.StatusCode));
            foreach (var response in responses) response.Dispose();
        }
        finally { await server.StopAsync(); }
    }

    [Fact]
    public async Task Max_connections_limits_concurrent_handlers()
    {
        var entered = 0;
        var active = 0;
        var maxActive = 0;
        var firstEntered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var server = new HttpWireServer(async (request, _) =>
        {
            Interlocked.Increment(ref entered);
            var current = Interlocked.Increment(ref active);
            if (current > maxActive)
                maxActive = current;
            firstEntered.TrySetResult(true);
            await release.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Interlocked.Decrement(ref active);
            return HttpWireResponse.Empty(200);
        }, IPAddress.Loopback, 0, maxConnections: 1);
        server.Start();
        try
        {
            using var http = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{server.Port}") };
            var first = http.GetAsync(InfoPath);
            await firstEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            var second = http.GetAsync(InfoPath);
            await Task.Delay(250);
            Assert.Equal(1, Volatile.Read(ref entered));

            release.TrySetResult(true);
            var responses = await Task.WhenAll(first, second).WaitAsync(TimeSpan.FromSeconds(10));
            Assert.All(responses, response => Assert.Equal(HttpStatusCode.OK, response.StatusCode));
            Assert.Equal(2, entered);
            Assert.Equal(1, maxActive);
            foreach (var response in responses) response.Dispose();
        }
        finally
        {
            release.TrySetResult(true);
            await server.StopAsync();
        }
    }

    [Fact]
    public async Task Client_disconnect_mid_upload_surfaces_incomplete_body_to_handler()
    {
        var observed = new TaskCompletionSource<Exception>(TaskCreationOptions.RunContinuationsAsynchronously);
        var server = new HttpWireServer(async (request, _) =>
        {
            try
            {
                await request.Body.ReadAllBytesAsync(1000);
                observed.TrySetResult(null);
            }
            catch (Exception ex)
            {
                observed.TrySetResult(ex);
            }
            return HttpWireResponse.Empty(200);
        }, IPAddress.Loopback, 0);
        server.Start();
        try
        {
            using (var raw = await RawClient.ConnectAsync(server.Port))
            {
                await raw.WriteLineAsync("POST /api/localsend/v2/upload HTTP/1.1");
                await raw.WriteLineAsync("Host: 127.0.0.1");
                await raw.WriteLineAsync("Content-Length: 100");
                await raw.WriteLineAsync("");
                await raw.WriteRawAsync("abc");
            }
            var error = await observed.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.NotNull(error);
            Assert.Contains("Incomplete request body", error!.Message);
        }
        finally { await server.StopAsync(); }
    }

    [Fact]
    public async Task Stopping_the_server_aborts_a_waiting_connection()
    {
        var entered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var server = new HttpWireServer(async (request, cancellationToken) =>
        {
            entered.TrySetResult(true);
            await Task.Delay(Timeout.Infinite, cancellationToken);
            return HttpWireResponse.Empty(200);
        }, IPAddress.Loopback, 0);
        server.Start();
        using var raw = await RawClient.ConnectAsync(server.Port);
        await raw.WriteLineAsync("GET / HTTP/1.1");
        await raw.WriteLineAsync("Host: 127.0.0.1");
        await raw.WriteLineAsync("");
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));

        var stopping = server.StopAsync();
        await stopping.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.False(server.IsRunning);
    }

    private sealed class RawClient : IDisposable
    {
        private readonly TcpClient _client;
        private readonly NetworkStream _stream;

        private RawClient(TcpClient client)
        {
            _client = client;
            _stream = client.GetStream();
        }

        public static async Task<RawClient> ConnectAsync(int port)
        {
            var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, port);
            return new RawClient(client);
        }

        public Task WriteLineAsync(string line) => WriteRawAsync(line + "\r\n");

        public async Task WriteRawAsync(string text) => await WriteRawAsync(Encoding.UTF8.GetBytes(text));

        public async Task WriteRawAsync(byte[] bytes)
        {
            await _stream.WriteAsync(bytes, 0, bytes.Length);
            await _stream.FlushAsync();
        }

        public async Task<string> ReadLineAsync()
        {
            var buffer = new List<byte>();
            var one = new byte[1];
            while (true)
            {
                var read = await _stream.ReadAsync(one, 0, 1);
                if (read == 0) break;
                buffer.Add(one[0]);
                if (buffer.Count >= 2 && buffer[^2] == '\r' && buffer[^1] == '\n') break;
                if (buffer.Count > 4096) throw new InvalidOperationException("Line too long");
            }
            return Encoding.UTF8.GetString(buffer.ToArray());
        }

        public async Task<string> ReadToEndAsync()
        {
            using var target = new MemoryStream();
            await _stream.CopyToAsync(target);
            return Encoding.UTF8.GetString(target.ToArray());
        }

        public void Dispose()
        {
            _stream.Dispose();
            _client.Dispose();
        }
    }
}
