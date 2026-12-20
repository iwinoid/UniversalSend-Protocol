using System.Net;
using System.Net.Http;
using System.Text;
using UniversalSend.Models.Protocol;

namespace UniversalSend.Protocol.Tests;

public class LocalSendV2ClientTests
{
    private static readonly LocalSendPeer Peer = new LocalSendPeer
    {
        Host = "192.168.1.5", Port = 53317, Protocol = "http", Fingerprint = "rfp",
    };

    private static RegisterRequestDto LocalInfo() => new RegisterRequestDto
    {
        Alias = "UWP Phone", DeviceModel = "Lumia", DeviceType = "mobile",
        Fingerprint = "my-fp", Port = 53317, Protocol = "http", Download = false,
    };

    private static HttpResponseMessage Json(int status, string json) =>
        new HttpResponseMessage((HttpStatusCode)status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    [Fact]
    public async Task Register_posts_json_to_v2_register_and_parses_response()
    {
        HttpMethod method = null;
        Uri uri = null;
        string body = null;
        string mediaType = null;
        var handler = new CallbackHandler(async (request, _) =>
        {
            method = request.Method;
            uri = request.RequestUri;
            body = await request.Content!.ReadAsStringAsync();
            mediaType = request.Content.Headers.ContentType?.MediaType;
            return Json(200, """{"alias":"Receiver","version":"2.2","deviceModel":"Linux","deviceType":"desktop","fingerprint":"rfp","download":false}""");
        });
        var client = new LocalSendV2Client(new HttpClient(handler));

        var result = await client.RegisterAsync(Peer, LocalInfo());

        Assert.Equal(HttpMethod.Post, method);
        Assert.Equal("http://192.168.1.5:53317/api/localsend/v2/register", uri!.ToString());
        Assert.Equal("application/json", mediaType);
        var sent = ProtocolJson.Deserialize<RegisterRequestDto>(body!);
        Assert.Equal("UWP Phone", sent.Alias);
        Assert.Equal("2.2", sent.Version);
        Assert.Equal("http", sent.Protocol);
        Assert.Equal(53317, sent.Port);
        Assert.Equal("Receiver", result.Alias);
        Assert.Equal("rfp", result.Fingerprint);
    }

    [Fact]
    public async Task Get_info_gets_v2_info()
    {
        Uri uri = null;
        var handler = new CallbackHandler((request, _) =>
        {
            uri = request.RequestUri;
            Assert.Equal(HttpMethod.Get, request.Method);
            return Task.FromResult(Json(200, """{"alias":"Receiver","version":"2.2","fingerprint":"rfp","download":true}"""));
        });
        var client = new LocalSendV2Client(new HttpClient(handler));

        var info = await client.GetInfoAsync(Peer);

        Assert.Equal("http://192.168.1.5:53317/api/localsend/v2/info", uri!.ToString());
        Assert.True(info.Download);
    }

    [Fact]
    public async Task Prepare_upload_sends_pin_query_json_and_parses_session_tokens()
    {
        Uri uri = null;
        string body = null;
        HttpMethod method = null;
        var handler = new CallbackHandler(async (request, _) =>
        {
            uri = request.RequestUri;
            method = request.Method;
            body = await request.Content!.ReadAsStringAsync();
            return Json(200, """{"sessionId":"sess/1","files":{"f1":"tok+1"}}""");
        });
        var client = new LocalSendV2Client(new HttpClient(handler));
        var requestDto = new PrepareUploadRequestDto
        {
            Info = LocalInfo(),
            Files = new Dictionary<string, FileDto>
            {
                ["f1"] = new FileDto { Id = "f1", FileName = "a.txt", Size = 3, FileType = "text/plain" },
            },
        };

        var result = await client.PrepareUploadAsync(Peer, requestDto, "12&34");

        Assert.Equal(HttpMethod.Post, method);
        Assert.Equal("http://192.168.1.5:53317/api/localsend/v2/prepare-upload?pin=12%2634", uri!.ToString());
        Assert.Equal("f1", ProtocolJson.Deserialize<PrepareUploadRequestDto>(body!).Files["f1"].Id);
        Assert.Equal("sess/1", result!.SessionId);
        Assert.Equal("tok+1", result.Files["f1"]);
    }

    [Fact]
    public async Task Prepare_upload_204_means_no_files_were_accepted()
    {
        var handler = new CallbackHandler((request, _) =>
        {
            Assert.DoesNotContain("pin=", request.RequestUri!.Query);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NoContent));
        });
        var client = new LocalSendV2Client(new HttpClient(handler));

        var result = await client.PrepareUploadAsync(Peer, new PrepareUploadRequestDto());

        Assert.Null(result);
    }

    [Theory]
    [InlineData(400)]
    [InlineData(401)]
    [InlineData(403)]
    [InlineData(409)]
    [InlineData(429)]
    [InlineData(500)]
    public async Task Prepare_upload_maps_http_failure_to_typed_exception(int status)
    {
        var handler = new CallbackHandler((_, _) =>
            Task.FromResult(Json(status, $$"""{"message":"server says {{status}}"}""")));
        var client = new LocalSendV2Client(new HttpClient(handler));

        var error = await Assert.ThrowsAsync<LocalSendException>(() => client.PrepareUploadAsync(Peer, new PrepareUploadRequestDto()));

        Assert.Equal(status, error.StatusCode);
        Assert.Equal($"server says {status}", error.ServerMessage);
    }

    [Fact]
    public async Task Invalid_success_json_is_a_protocol_error_not_null()
    {
        var handler = new CallbackHandler((_, _) => Task.FromResult(Json(200, "not json")));
        var client = new LocalSendV2Client(new HttpClient(handler));

        var error = await Assert.ThrowsAsync<LocalSendException>(() => client.GetInfoAsync(Peer));

        Assert.Equal(LocalSendException.InvalidResponseCode, error.StatusCode);
    }

    [Fact]
    public async Task Upload_streams_content_with_encoded_query_progress_and_length()
    {
        var data = new byte[150_000];
        for (var i = 0; i < data.Length; i++) data[i] = (byte)(i % 251);
        Uri uri = null;
        byte[] received = null;
        long? contentLength = null;
        HttpMethod method = null;
        var handler = new CallbackHandler(async (request, _) =>
        {
            uri = request.RequestUri;
            method = request.Method;
            contentLength = request.Content!.Headers.ContentLength;
            using var target = new MemoryStream();
            await request.Content.CopyToAsync(target);
            received = target.ToArray();
            return new HttpResponseMessage(HttpStatusCode.OK);
        });
        var client = new LocalSendV2Client(new HttpClient(handler));
        using var input = new MemoryStream(data);
        var progress = new List<long>();

        await client.UploadAsync(Peer, "sess/1", "f&1", "tok+1", input, data.Length,
            new InlineProgress<long>(progress.Add));

        Assert.Equal(HttpMethod.Post, method);
        Assert.Equal("http://192.168.1.5:53317/api/localsend/v2/upload?sessionId=sess%2F1&fileId=f%261&token=tok%2B1", uri!.ToString());
        Assert.Equal(data.Length, contentLength);
        Assert.True(received!.SequenceEqual(data));
        Assert.Equal(data.Length, progress[^1]);
        Assert.Equal(progress.OrderBy(x => x).ToArray(), progress.ToArray());
        Assert.True(progress.Count > 1);
    }

    [Fact]
    public async Task Upload_failure_is_typed_and_progress_may_be_null()
    {
        var handler = new CallbackHandler(async (request, _) =>
        {
            await request.Content!.CopyToAsync(Stream.Null);
            return Json(422, """{"message":"Checksum mismatch"}""");
        });
        var client = new LocalSendV2Client(new HttpClient(handler));
        using var input = new MemoryStream(new byte[10]);

        var error = await Assert.ThrowsAsync<LocalSendException>(() =>
            client.UploadAsync(Peer, "s", "f", "t", input, 10));

        Assert.Equal(422, error.StatusCode);
        Assert.Equal("Checksum mismatch", error.ServerMessage);
    }

    [Fact]
    public async Task Cancel_posts_session_id_query()
    {
        Uri uri = null;
        HttpMethod method = null;
        var handler = new CallbackHandler((request, _) =>
        {
            uri = request.RequestUri;
            method = request.Method;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        });
        var client = new LocalSendV2Client(new HttpClient(handler));

        await client.CancelAsync(Peer, "sess/1");

        Assert.Equal(HttpMethod.Post, method);
        Assert.Equal("http://192.168.1.5:53317/api/localsend/v2/cancel?sessionId=sess%2F1", uri!.ToString());
    }

    [Fact]
    public async Task Transport_exception_is_wrapped_without_losing_inner_error()
    {
        var handler = new CallbackHandler((_, _) => throw new HttpRequestException("connection refused"));
        var client = new LocalSendV2Client(new HttpClient(handler));

        var error = await Assert.ThrowsAsync<LocalSendException>(() => client.GetInfoAsync(Peer));

        Assert.Equal(LocalSendException.NetworkErrorCode, error.StatusCode);
        Assert.IsType<HttpRequestException>(error.InnerException);
    }

    [Fact]
    public void Ipv6_host_is_bracketed_in_api_uri()
    {
        var uri = LocalSendV2Client.BuildApiUri("http", "fe80::1", 53317, "info", null);
        Assert.Equal("http://[fe80::1]:53317/api/localsend/v2/info", uri.ToString());
    }

    [Theory]
    [InlineData("ftp", "192.168.1.2")]
    [InlineData("http", "http://evil")]
    [InlineData("http", "")]
    public async Task Invalid_peer_protocol_or_host_is_rejected(string protocol, string host)
    {
        var peer = new LocalSendPeer { Protocol = protocol, Host = host, Port = 53317 };
        var client = new LocalSendV2Client(new HttpClient(new CallbackHandler((_, _) => throw new InvalidOperationException())));
        await Assert.ThrowsAsync<ArgumentException>(() => client.GetInfoAsync(peer));
    }

    [Fact]
    public async Task Oversized_success_response_is_rejected()
    {
        var body = new string('x', 1024 * 1024 + 1);
        var handler = new CallbackHandler((_, _) => Task.FromResult(Json(200, body)));
        var client = new LocalSendV2Client(new HttpClient(handler));

        var error = await Assert.ThrowsAsync<LocalSendException>(() => client.GetInfoAsync(Peer));

        Assert.Equal(LocalSendException.InvalidResponseCode, error.StatusCode);
        Assert.Contains("too large", error.Message);
    }

    [Fact]
    public async Task Oversized_error_response_keeps_the_http_status()
    {
        var body = new string('x', 1024 * 1024 + 1);
        var handler = new CallbackHandler((_, _) => Task.FromResult(Json(500, body)));
        var client = new LocalSendV2Client(new HttpClient(handler));

        var error = await Assert.ThrowsAsync<LocalSendException>(() => client.GetInfoAsync(Peer));

        Assert.Equal(500, error.StatusCode);
    }

    private sealed class CallbackHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> _callback;
        public CallbackHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> callback) => _callback = callback;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            _callback(request, cancellationToken);
    }

    private sealed class InlineProgress<T> : IProgress<T>
    {
        private readonly Action<T> _report;
        public InlineProgress(Action<T> report) => _report = report;
        public void Report(T value) => _report(value);
    }
}
