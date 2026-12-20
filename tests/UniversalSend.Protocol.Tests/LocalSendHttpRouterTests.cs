using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using UniversalSend.Models.Protocol;

namespace UniversalSend.Protocol.Tests;

public class LocalSendHttpRouterTests
{
    private const string HelloHash = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
    private const string PreparePath = "/api/localsend/v2/prepare-upload";
    private const string RegisterPath = "/api/localsend/v2/register";

    [Fact]
    public async Task Info_get_returns_public_info_without_port_protocol_or_announce()
    {
        await using var rig = new Rig();
        using var response = await rig.Http.GetAsync("/api/localsend/v2/info");
        var obj = JObject.Parse(await response.Content.ReadAsStringAsync());

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal("UniversalSend Phone", obj["alias"]!.Value<string>());
        Assert.Equal("2.2", obj["version"]!.Value<string>());
        Assert.Equal("localfp", obj["fingerprint"]!.Value<string>());
        Assert.Equal("Lumia 950 XL", obj["deviceModel"]!.Value<string>());
        Assert.Equal("mobile", obj["deviceType"]!.Value<string>());
        Assert.False(obj["download"]!.Value<bool>());
        Assert.Null(obj["port"]);
        Assert.Null(obj["protocol"]);
        Assert.Null(obj["announce"]);
    }

    [Fact]
    public async Task Register_records_peer_and_returns_public_info_without_port_or_protocol()
    {
        await using var rig = new Rig();
        var request = SenderInfo("Sender PC");
        using var response = await PostJsonAsync(rig.Http, RegisterPath, request);
        var obj = JObject.Parse(await response.Content.ReadAsStringAsync());

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Single(rig.Host.Registered);
        Assert.Equal("Sender PC", rig.Host.Registered[0].Alias);
        Assert.Equal("senderfp", rig.Host.Registered[0].Fingerprint);
        Assert.Equal("http", rig.Host.Registered[0].Protocol);
        Assert.Equal("127.0.0.1", rig.Host.RegisteredFrom[0]);
        Assert.Equal("UniversalSend Phone", obj["alias"]!.Value<string>());
        Assert.Null(obj["port"]);
        Assert.Null(obj["protocol"]);
    }

    [Fact]
    public async Task Register_rejects_malformed_json_and_missing_fingerprint()
    {
        await using var rig = new Rig();
        using var badJson = await rig.Http.PostAsync(RegisterPath,
            new StringContent("not json", Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.BadRequest, badJson.StatusCode);
        Assert.Contains("Invalid JSON", await badJson.Content.ReadAsStringAsync());

        var missingFp = SenderInfo("PC");
        missingFp.Fingerprint = "";
        using var invalid = await PostJsonAsync(rig.Http, RegisterPath, missingFp);
        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
        Assert.Empty(rig.Host.Registered);
    }

    [Theory]
    [InlineData("GET", "/api/localsend/v2/register", "POST")]
    [InlineData("POST", "/api/localsend/v2/info", "GET")]
    [InlineData("GET", "/api/localsend/v2/prepare-upload", "POST")]
    [InlineData("GET", "/api/localsend/v2/upload", "POST")]
    [InlineData("GET", "/api/localsend/v2/cancel", "POST")]
    public async Task Wrong_method_returns_405_with_allow_header(string method, string path, string allow)
    {
        await using var rig = new Rig();
        using var request = new HttpRequestMessage(new HttpMethod(method), path);
        using var response = await rig.Http.SendAsync(request);
        Assert.Equal(HttpStatusCode.MethodNotAllowed, response.StatusCode);
        Assert.Equal(allow, response.Content.Headers.Allow.Single());
    }

    [Fact]
    public async Task Unknown_route_returns_404_json()
    {
        await using var rig = new Rig();
        using var response = await rig.Http.GetAsync("/api/localsend/v2/not-a-route");
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Contains("Not found", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Prepare_upload_enforces_pin_before_asking_the_user()
    {
        await using var rig = new Rig(pin: "2468");
        var payload = PreparePayload(File("f1", 5, HelloHash));

        using var missing = await PostJsonAsync(rig.Http, PreparePath, payload);
        Assert.Equal(HttpStatusCode.Unauthorized, missing.StatusCode);
        Assert.Contains("\"message\":\"PIN required\"", await missing.Content.ReadAsStringAsync());
        Assert.Empty(rig.Host.Prompts);

        using var wrong = await PostJsonAsync(rig.Http, PreparePath + "?pin=0000", payload);
        Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
        Assert.Contains("Invalid PIN", await wrong.Content.ReadAsStringAsync());
        Assert.Empty(rig.Host.Prompts);

        using var ok = await PostJsonAsync(rig.Http, PreparePath + "?pin=2468", payload);
        var obj = JObject.Parse(await ok.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        Assert.Single(rig.Host.Prompts);
        Assert.False(string.IsNullOrEmpty(obj["sessionId"]!.Value<string>()));
        Assert.False(string.IsNullOrEmpty(obj["files"]!["f1"]!.Value<string>()));
    }

    [Fact]
    public async Task Prepare_rejects_bad_pin_before_reading_the_body()
    {
        await using var rig = new Rig(pin: "2468");
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, rig.Server.Port);
        using var stream = tcp.GetStream();
        var head = "POST " + PreparePath + "?pin=0000 HTTP/1.1\r\n" +
                   "Host: 127.0.0.1\r\n" +
                   "Content-Type: application/json\r\n" +
                   "Content-Length: 64000000\r\n" +
                   "Connection: close\r\n\r\n";
        var headBytes = Encoding.ASCII.GetBytes(head);
        await stream.WriteAsync(headBytes, 0, headBytes.Length);
        var buffer = new byte[4096];
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        var read = await stream.ReadAsync(buffer, 0, buffer.Length, timeout.Token);

        var response = Encoding.ASCII.GetString(buffer, 0, read);
        Assert.StartsWith("HTTP/1.1 401", response);
        Assert.Empty(rig.Host.Prompts);
        Assert.False(rig.Sessions.HasPendingUpload);
    }

    [Fact]
    public async Task Prepare_upload_waits_for_decision_holds_slot_and_returns_accepted_subset()
    {
        await using var rig = new Rig();
        var decided = new TaskCompletionSource<IncomingUploadDecision>(TaskCreationOptions.RunContinuationsAsynchronously);
        var prompted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        rig.Host.Confirmation = async (pending, ct) =>
        {
            prompted.TrySetResult(true);
            using (ct.Register(() => decided.TrySetCanceled(ct)))
                return await decided.Task;
        };
        var payload = PreparePayload(File("f1", 5), File("f2", 6));

        var firstTask = PostJsonAsync(rig.Http, PreparePath, payload);
        await prompted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(rig.Sessions.HasPendingUpload);
        Assert.Equal(2, rig.Host.Prompts[0].Files.Count);

        using (var busy = await PostJsonAsync(rig.Http, PreparePath, PreparePayload(File("f3", 1))))
        {
            Assert.Equal(HttpStatusCode.Conflict, busy.StatusCode);
            Assert.Contains("Blocked by another session", await busy.Content.ReadAsStringAsync());
        }

        decided.SetResult(IncomingUploadDecision.Accept(new[] { "f2" }));
        using var first = await firstTask.WaitAsync(TimeSpan.FromSeconds(5));
        var obj = JObject.Parse(await first.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Single(obj["files"]!.Children());
        Assert.True(obj["files"]!["f2"] != null);
        Assert.True(obj["files"]!["f1"] == null);
        Assert.True(rig.Sessions.HasActiveUpload);
    }

    [Fact]
    public async Task Prepare_rejection_returns_403_and_frees_slot()
    {
        await using var rig = new Rig();
        rig.Host.Confirmation = (pending, _) => Task.FromResult(IncomingUploadDecision.Reject());
        var payload = PreparePayload(File("f1", 5));

        using var rejected = await PostJsonAsync(rig.Http, PreparePath, payload);
        Assert.Equal(HttpStatusCode.Forbidden, rejected.StatusCode);
        Assert.Contains("\"message\":\"Rejected\"", await rejected.Content.ReadAsStringAsync());
        Assert.False(rig.Sessions.HasPendingUpload);

        rig.Host.Confirmation = (pending, _) => Task.FromResult(IncomingUploadDecision.Accept(pending.Files.Keys));
        using var retry = await PostJsonAsync(rig.Http, PreparePath, payload);
        Assert.Equal(HttpStatusCode.OK, retry.StatusCode);
    }

    [Fact]
    public async Task Sender_cancel_while_waiting_confirmation_unblocks_request_with_403()
    {
        await using var rig = new Rig();
        var prompted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        rig.Host.Confirmation = async (pending, ct) =>
        {
            prompted.TrySetResult(true);
            await Task.Delay(Timeout.Infinite, ct);
            return IncomingUploadDecision.Accept(pending.Files.Keys);
        };
        var prepareTask = PostJsonAsync(rig.Http, PreparePath, PreparePayload(File("f1", 5)));
        await prompted.Task.WaitAsync(TimeSpan.FromSeconds(5));

        using (var cancel = await rig.Http.PostAsync("/api/localsend/v2/cancel", null))
            Assert.Equal(HttpStatusCode.OK, cancel.StatusCode);
        using var response = await prepareTask.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains("Cancelled by sender", await response.Content.ReadAsStringAsync());
        Assert.False(rig.Sessions.HasPendingUpload);

        rig.Host.Confirmation = (pending, _) => Task.FromResult(IncomingUploadDecision.Accept(pending.Files.Keys));
        using var next = await PostJsonAsync(rig.Http, PreparePath, PreparePayload(File("f2", 5)));
        Assert.Equal(HttpStatusCode.OK, next.StatusCode);
    }

    [Fact]
    public async Task Client_and_router_complete_a_real_streamed_upload_end_to_end()
    {
        await using var rig = new Rig();
        var payload = PreparePayload(File("f1", 5, HelloHash, "note.txt", "text/plain"));
        var prepared = await rig.Client.PrepareUploadAsync(rig.Peer, payload);
        Assert.NotNull(prepared);
        using var input = new MemoryStream(Encoding.UTF8.GetBytes("hello"));
        var progress = new List<long>();

        await rig.Client.UploadAsync(rig.Peer, prepared!.SessionId, "f1", prepared.Files["f1"], input, 5,
            new InlineProgress<long>(progress.Add));

        var target = Assert.Single(rig.Host.Targets);
        Assert.True(target.Committed);
        Assert.False(target.Aborted);
        Assert.Equal("note.txt", target.SavedFileName);
        Assert.Equal("hello", Encoding.UTF8.GetString(target.Bytes!));
        Assert.Equal(5, progress[^1]);
        Assert.Equal(5, rig.Host.ProgressReports[^1]);
        var finished = Assert.Single(rig.Host.Finished);
        Assert.Equal(200, finished.Finish.StatusCode);
        Assert.Equal("note.txt", finished.SavedFileName);
        Assert.Equal("text/plain", finished.Reservation.File.FileType);
        Assert.Equal(HelloHash, finished.Reservation.ExpectedSha256);
        Assert.Equal("note.txt", rig.Host.TargetsOpened[0].File.FileName);
        Assert.False(rig.Sessions.HasActiveUpload);
    }

    [Fact]
    public async Task Checksum_mismatch_aborts_targets_and_allows_retry_with_same_session()
    {
        await using var rig = new Rig();
        var prepared = await rig.Client.PrepareUploadAsync(rig.Peer, PreparePayload(File("f1", 5, HelloHash)));
        var token = prepared!.Files["f1"];
        using (var wrong = new MemoryStream(Encoding.UTF8.GetBytes("hellx")))
        {
            var error = await Assert.ThrowsAsync<LocalSendException>(() =>
                rig.Client.UploadAsync(rig.Peer, prepared.SessionId, "f1", token, wrong, 5));
            Assert.Equal(422, error.StatusCode);
        }

        Assert.True(rig.Host.Targets[0].Aborted);
        Assert.False(rig.Host.Targets[0].Committed);
        Assert.True(rig.Sessions.HasActiveUpload);
        Assert.Equal(422, rig.Host.Finished[0].Finish.StatusCode);

        using (var good = new MemoryStream(Encoding.UTF8.GetBytes("hello")))
            await rig.Client.UploadAsync(rig.Peer, prepared.SessionId, "f1", token, good, 5);

        Assert.True(rig.Host.Targets[1].Committed);
        Assert.Equal("hello", Encoding.UTF8.GetString(rig.Host.Targets[1].Bytes!));
        Assert.False(rig.Sessions.HasActiveUpload);
    }

    [Fact]
    public async Task Bad_upload_token_returns_403_before_opening_a_target()
    {
        await using var rig = new Rig();
        var prepared = await rig.Client.PrepareUploadAsync(rig.Peer, PreparePayload(File("f1", 5)));
        using var input = new MemoryStream(new byte[5]);

        var error = await Assert.ThrowsAsync<LocalSendException>(() =>
            rig.Client.UploadAsync(rig.Peer, prepared!.SessionId, "f1", "wrong-token", input, 5));

        Assert.Equal(403, error.StatusCode);
        Assert.Empty(rig.Host.Targets);
        Assert.True(rig.Sessions.HasActiveUpload);
    }

    [Fact]
    public async Task Oversized_content_length_is_rejected_before_opening_a_target_and_notifies_host()
    {
        await using var rig = new Rig();
        var prepared = await rig.Client.PrepareUploadAsync(rig.Peer, PreparePayload(File("f1", 5)));

        using (var response = await rig.Http.PostAsync(UploadUri(prepared, "f1"),
                   new ByteArrayContent(new byte[6])))
            Assert.Equal((HttpStatusCode)413, response.StatusCode);

        Assert.Empty(rig.Host.Targets);
        var finished = Assert.Single(rig.Host.Finished);
        Assert.Equal(413, finished.Finish.StatusCode);
        Assert.Equal(ReceiveSessionManager.UploadFileStatus.Failed, finished.Finish.FileStatus);
        Assert.True(rig.Sessions.HasActiveUpload);

        using (var good = new MemoryStream(Encoding.UTF8.GetBytes("hello")))
            await rig.Client.UploadAsync(rig.Peer, prepared.SessionId, "f1", prepared.Files["f1"], good, 5);

        Assert.True(Assert.Single(rig.Host.Targets).Committed);
        Assert.Equal(200, rig.Host.Finished[^1].Finish.StatusCode);
    }

    [Fact]
    public async Task Chunked_upload_exceeding_declared_size_is_rejected_and_notifies_host()
    {
        await using var rig = new Rig();
        var prepared = await rig.Client.PrepareUploadAsync(rig.Peer, PreparePayload(File("f1", 5)));
        using var request = new HttpRequestMessage(HttpMethod.Post, UploadUri(prepared, "f1"))
        {
            Content = new StreamContent(new MemoryStream(new byte[6])),
        };
        request.Headers.TransferEncodingChunked = true;

        using (var response = await rig.Http.SendAsync(request))
            Assert.Equal((HttpStatusCode)413, response.StatusCode);

        Assert.True(Assert.Single(rig.Host.Targets).Aborted);
        var finished = Assert.Single(rig.Host.Finished);
        Assert.Equal(413, finished.Finish.StatusCode);
        Assert.True(rig.Sessions.HasActiveUpload);
    }

    [Fact]
    public async Task Target_open_failure_notifies_host_and_allows_retry()
    {
        await using var rig = new Rig();
        var prepared = await rig.Client.PrepareUploadAsync(rig.Peer, PreparePayload(File("f1", 5)));
        var originalFactory = rig.Host.TargetFactory;
        rig.Host.TargetFactory = (reservation, ct) => throw new IOException("disk full");

        using (var input = new MemoryStream(Encoding.UTF8.GetBytes("hello")))
        {
            var error = await Assert.ThrowsAsync<LocalSendException>(() =>
                rig.Client.UploadAsync(rig.Peer, prepared.SessionId, "f1", prepared.Files["f1"], input, 5));
            Assert.Equal(500, error.StatusCode);
        }

        Assert.Empty(rig.Host.Targets);
        var failed = Assert.Single(rig.Host.Finished);
        Assert.Equal(500, failed.Finish.StatusCode);
        Assert.True(rig.Sessions.HasActiveUpload);

        rig.Host.TargetFactory = originalFactory;
        using (var retry = new MemoryStream(Encoding.UTF8.GetBytes("hello")))
            await rig.Client.UploadAsync(rig.Peer, prepared.SessionId, "f1", prepared.Files["f1"], retry, 5);
        Assert.True(Assert.Single(rig.Host.Targets).Committed);
    }

    [Theory]
    [InlineData(false, null, "fp", true)]
    [InlineData(true, null, "fp", false)]
    [InlineData(true, "", "fp", false)]
    [InlineData(true, "fp", null, false)]
    [InlineData(true, "AABB", "aabb", true)]
    public void Tls_requests_require_a_matching_peer_certificate_fingerprint(
        bool isTls, string peerFingerprint, string claimedFingerprint, bool expected)
    {
        Assert.Equal(expected,
            LocalSendHttpRouter.IsPeerCertificateConsistent(isTls, peerFingerprint, claimedFingerprint));
    }

    [Fact]
    public async Task Cancel_unknown_session_is_still_200_and_matching_active_cancel_clears_it()
    {
        await using var rig = new Rig();
        var prepared = await rig.Client.PrepareUploadAsync(rig.Peer, PreparePayload(File("f1", 5)));

        await rig.Client.CancelAsync(rig.Peer, "does-not-exist");
        Assert.True(rig.Sessions.HasActiveUpload);
        await rig.Client.CancelAsync(rig.Peer, prepared!.SessionId);
        Assert.False(rig.Sessions.HasActiveUpload);
    }

    [Fact]
    public async Task Malformed_prepare_json_returns_400_without_prompting_user()
    {
        await using var rig = new Rig();
        using var response = await rig.Http.PostAsync(PreparePath,
            new StringContent("{not json", Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("Invalid JSON", await response.Content.ReadAsStringAsync());
        Assert.Empty(rig.Host.Prompts);
    }

    private static RegisterRequestDto SenderInfo(string alias = "Sender")
    {
        return new RegisterRequestDto
        {
            Alias = alias,
            Version = "2.2",
            DeviceModel = "PC",
            DeviceType = "desktop",
            Fingerprint = "senderfp",
            Port = 53317,
            Protocol = "http",
            Download = false,
        };
    }

    private static PrepareUploadRequestDto PreparePayload(params FileDto[] files)
    {
        var request = new PrepareUploadRequestDto { Info = SenderInfo() };
        foreach (var file in files)
            request.Files[file.Id] = file;
        return request;
    }

    private static FileDto File(string id, long size = 5, string sha256 = null, string name = null, string type = null)
    {
        return new FileDto
        {
            Id = id, FileName = name ?? id + ".bin", Size = size,
            FileType = type ?? "application/octet-stream", Sha256 = sha256,
        };
    }

    private static Task<HttpResponseMessage> PostJsonAsync(HttpClient http, string path, object body)
    {
        return http.PostAsync(path, new StringContent(ProtocolJson.Serialize(body), Encoding.UTF8, "application/json"));
    }

    private static string UploadUri(PrepareUploadResponseDto prepared, string fileId)
    {
        return "/api/localsend/v2/upload?sessionId=" + Uri.EscapeDataString(prepared.SessionId) +
               "&fileId=" + Uri.EscapeDataString(fileId) +
               "&token=" + Uri.EscapeDataString(prepared.Files[fileId]);
    }

    private sealed class Rig : IAsyncDisposable
    {
        private readonly HttpClient _senderHttp;

        public Rig(string pin = null)
        {
            Host = new FakeHost();
            Sessions = new ReceiveSessionManager(pin);
            var router = new LocalSendHttpRouter(Sessions, Host);
            Server = new HttpWireServer(router.HandleAsync, IPAddress.Loopback, 0);
            Server.Start();
            Http = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{Server.Port}") };
            _senderHttp = new HttpClient();
            Client = new LocalSendV2Client(_senderHttp);
            Peer = new LocalSendPeer { Host = "127.0.0.1", Port = Server.Port, Protocol = "http", Fingerprint = "localfp" };
        }

        public FakeHost Host { get; }
        public ReceiveSessionManager Sessions { get; }
        public HttpWireServer Server { get; }
        public HttpClient Http { get; }
        public LocalSendV2Client Client { get; }
        public LocalSendPeer Peer { get; }

        public async ValueTask DisposeAsync()
        {
            Http.Dispose();
            _senderHttp.Dispose();
            await Server.StopAsync();
        }
    }

    private sealed class FakeHost : ILocalSendHost
    {
        public FakeHost()
        {
            Confirmation = (pending, _) =>
                Task.FromResult(IncomingUploadDecision.Accept(pending.Files.Keys));
            TargetFactory = (reservation, _) =>
            {
                var target = new MemoryUploadTarget(reservation.File.FileName);
                lock (Targets) Targets.Add(target);
                return Task.FromResult<IUploadFileTarget>(target);
            };
        }

        public DeviceInfoDto Local = new DeviceInfoDto
        {
            Alias = "UniversalSend Phone", DeviceModel = "Lumia 950 XL", DeviceType = "mobile",
            Fingerprint = "localfp", Download = false,
        };
        public Func<PendingUploadPreparation, CancellationToken, Task<IncomingUploadDecision>> Confirmation;
        public Func<UploadReservation, CancellationToken, Task<IUploadFileTarget>> TargetFactory;
        public List<RegisterRequestDto> Registered { get; } = new();
        public List<string> RegisteredFrom { get; } = new();
        public List<PendingUploadPreparation> Prompts { get; } = new();
        public List<MemoryUploadTarget> Targets { get; } = new();
        public List<UploadReservation> TargetsOpened { get; } = new();
        public List<long> ProgressReports { get; } = new();
        public List<(UploadReservation Reservation, UploadFinishResult Finish, string SavedFileName)> Finished { get; } = new();

        public DeviceInfoDto GetLocalInfo() => Local;
        public void OnPeerRegistered(RegisterRequestDto peer, string remoteIp)
        {
            lock (Registered) { Registered.Add(peer); RegisteredFrom.Add(remoteIp); }
        }
        public Task<IncomingUploadDecision> RequestUploadConfirmationAsync(PendingUploadPreparation pending, CancellationToken ct)
        {
            lock (Prompts) Prompts.Add(pending);
            return Confirmation(pending, ct);
        }
        public Task<IUploadFileTarget> OpenUploadTargetAsync(UploadReservation reservation, CancellationToken ct)
        {
            lock (TargetsOpened) TargetsOpened.Add(reservation);
            return TargetFactory(reservation, ct);
        }
        public void OnUploadProgress(UploadReservation reservation, long bytesReceived)
        {
            lock (ProgressReports) ProgressReports.Add(bytesReceived);
        }
        public Task OnUploadFinishedAsync(UploadReservation reservation, UploadFinishResult finish, string savedFileName, CancellationToken ct)
        {
            lock (Finished) Finished.Add((reservation, finish, savedFileName));
            return Task.CompletedTask;
        }
    }

    private sealed class MemoryUploadTarget : IUploadFileTarget
    {
        private readonly MemoryStream _buffer = new();
        public MemoryUploadTarget(string savedFileName) => SavedFileName = savedFileName;
        public Stream Content => _buffer;
        public string SavedFileName { get; }
        public byte[] Bytes { get; private set; }
        public bool Committed { get; private set; }
        public bool Aborted { get; private set; }
        public Task CommitAsync(CancellationToken ct)
        {
            Bytes = _buffer.ToArray();
            Committed = true;
            return Task.CompletedTask;
        }
        public Task AbortAsync()
        {
            Aborted = true;
            return Task.CompletedTask;
        }
        public void Dispose() => _buffer.Dispose();
    }

    private sealed class InlineProgress<T> : IProgress<T>
    {
        private readonly Action<T> _report;
        public InlineProgress(Action<T> report) => _report = report;
        public void Report(T value) => _report(value);
    }
}
