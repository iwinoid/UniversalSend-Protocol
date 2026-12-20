using System.Text;
using UniversalSend.Models.Protocol;

namespace UniversalSend.Protocol.Tests;

public class ReceiveSessionTests
{
    private const string Peer = "192.168.1.10";
    private const string OtherPeer = "192.168.1.11";
    private static readonly string HelloHash = ProtocolCrypto.Sha256Hex(Encoding.UTF8.GetBytes("hello"));

    private static PrepareUploadRequestDto UploadRequest(params FileDto[] files)
    {
        var request = new PrepareUploadRequestDto
        {
            Info = new RegisterRequestDto
            {
                Alias = "Sender",
                DeviceType = "desktop",
                Fingerprint = "sender-fp",
                Port = ProtocolConstants.DefaultPort,
                Protocol = "http",
            },
        };
        foreach (var file in files)
            request.Files[file.Id] = file;
        return request;
    }

    private static FileDto File(string id, long size = 5, string sha256 = null)
    {
        return new FileDto
        {
            Id = id,
            FileName = id + ".bin",
            Size = size,
            FileType = "application/octet-stream",
            Sha256 = sha256,
        };
    }

    private static (string SessionId, Dictionary<string, string> Tokens) Accept(
        ReceiveSessionManager manager, PrepareUploadRequestDto request, params string[] accepted)
    {
        var start = manager.TryBeginPrepare(Peer, null, request);
        Assert.True(start.IsPending);
        var result = manager.AcceptPreparedUpload(start.Pending!.SessionId, accepted);
        Assert.Equal(200, result.StatusCode);
        return (start.Pending.SessionId, result.Response!.Files);
    }

    [Fact]
    public void First_prepare_pends_and_holds_the_single_session_slot()
    {
        var manager = new ReceiveSessionManager();
        var first = manager.TryBeginPrepare(Peer, null, UploadRequest(File("f1")));

        Assert.True(first.IsPending);
        Assert.Equal(0, first.StatusCode);
        Assert.Matches("^[0-9a-f]{32}$", first.Pending!.SessionId);
        Assert.Equal(Peer, first.Pending.PeerIp);
        Assert.True(first.Pending.Files.ContainsKey("f1"));

        var second = manager.TryBeginPrepare(OtherPeer, null, UploadRequest(File("f2")));
        Assert.False(second.IsPending);
        Assert.Equal(409, second.StatusCode);
        Assert.Equal("Blocked by another session", second.Message);
    }

    [Fact]
    public void Decline_returns_403_and_clears_pending_slot()
    {
        var manager = new ReceiveSessionManager();
        var start = manager.TryBeginPrepare(Peer, null, UploadRequest(File("f1")));
        var declined = manager.DeclinePreparedUpload(start.Pending!.SessionId);

        Assert.Equal(403, declined.StatusCode);
        Assert.Equal("Rejected", declined.Message);
        Assert.True(manager.TryBeginPrepare(Peer, null, UploadRequest(File("f1"))).IsPending);
    }

    [Fact]
    public void Accepting_a_subset_returns_only_accepted_file_tokens()
    {
        var manager = new ReceiveSessionManager();
        var start = manager.TryBeginPrepare(Peer, null, UploadRequest(File("f1"), File("f2")));

        var accepted = manager.AcceptPreparedUpload(start.Pending!.SessionId, new[] { "f2", "not-present" });

        Assert.Equal(200, accepted.StatusCode);
        Assert.Equal(start.Pending.SessionId, accepted.Response!.SessionId);
        Assert.Single(accepted.Response.Files);
        Assert.True(accepted.Response.Files.ContainsKey("f2"));
        Assert.False(accepted.Response.Files.ContainsKey("f1"));
        Assert.Matches("^[0-9a-f]{32}$", accepted.Response.Files["f2"]);
        Assert.Equal(409, manager.TryBeginPrepare(OtherPeer, null, UploadRequest(File("f3"))).StatusCode);
    }

    [Fact]
    public void Accepting_no_files_returns_204_and_frees_pending_slot()
    {
        var manager = new ReceiveSessionManager();
        var start = manager.TryBeginPrepare(Peer, null, UploadRequest(File("f1")));

        var accepted = manager.AcceptPreparedUpload(start.Pending!.SessionId, Array.Empty<string>());

        Assert.Equal(204, accepted.StatusCode);
        Assert.Null(accepted.Response);
        Assert.True(manager.TryBeginPrepare(OtherPeer, null, UploadRequest(File("f1"))).IsPending);
    }

    [Fact]
    public void Abandoning_a_pending_prepare_releases_the_slot()
    {
        var manager = new ReceiveSessionManager();
        var start = manager.TryBeginPrepare(Peer, null, UploadRequest(File("f1")));
        manager.AbandonPreparedUpload(start.Pending!.SessionId);
        Assert.True(manager.TryBeginPrepare(Peer, null, UploadRequest(File("f1"))).IsPending);
    }

    [Fact]
    public void Invalid_requests_are_rejected_before_taking_the_slot()
    {
        var manager = new ReceiveSessionManager();
        var empty = manager.TryBeginPrepare(Peer, null, UploadRequest());
        Assert.Equal(400, empty.StatusCode);
        Assert.False(empty.IsPending);
        Assert.Equal(400, manager.TryBeginPrepare(Peer, null, null).StatusCode);
        Assert.True(manager.TryBeginPrepare(Peer, null, UploadRequest(File("f1"))).IsPending);
    }

    [Fact]
    public void Pin_missing_and_wrong_attempts_are_counted_per_source_ip()
    {
        var manager = new ReceiveSessionManager(pin: "123456");

        var missing = manager.TryBeginPrepare(Peer, null, UploadRequest(File("f1")));
        Assert.Equal(401, missing.StatusCode);
        Assert.Equal("PIN required", missing.Message);

        for (var i = 0; i < 3; i++)
        {
            var wrong = manager.TryBeginPrepare(Peer, "000000", UploadRequest(File("f1")));
            Assert.Equal(401, wrong.StatusCode);
            Assert.Equal("Invalid PIN", wrong.Message);
        }

        var locked = manager.TryBeginPrepare(Peer, "123456", UploadRequest(File("f1")));
        Assert.Equal(429, locked.StatusCode);
        Assert.Equal("Too many requests", locked.Message);

        var otherIpStillWorks = manager.TryBeginPrepare(OtherPeer, "123456", UploadRequest(File("f1")));
        Assert.True(otherIpStillWorks.IsPending);
    }

    [Fact]
    public void Correct_pin_resets_previous_failed_attempts()
    {
        var manager = new ReceiveSessionManager(pin: "123456");
        Assert.Equal(401, manager.TryBeginPrepare(Peer, "bad", UploadRequest(File("f1"))).StatusCode);
        Assert.Equal(401, manager.TryBeginPrepare(Peer, "bad", UploadRequest(File("f1"))).StatusCode);

        var ok = manager.TryBeginPrepare(Peer, "123456", UploadRequest(File("f1")));
        Assert.True(ok.IsPending);
        manager.DeclinePreparedUpload(ok.Pending!.SessionId);

        Assert.Equal(401, manager.TryBeginPrepare(Peer, "bad", UploadRequest(File("f1"))).StatusCode);
        Assert.True(manager.TryBeginPrepare(Peer, "123456", UploadRequest(File("f1"))).IsPending);
    }

    [Fact]
    public void Pin_precheck_works_before_a_body_is_parsed_and_counts_failed_attempts()
    {
        var manager = new ReceiveSessionManager(pin: "123456");

        Assert.Equal(401, manager.CheckPinBeforeBody(Peer, null).StatusCode);
        Assert.Equal(401, manager.CheckPinBeforeBody(Peer, "bad").StatusCode);
        Assert.Equal(401, manager.CheckPinBeforeBody(Peer, "bad").StatusCode);
        Assert.Equal(401, manager.CheckPinBeforeBody(Peer, "bad").StatusCode);
        Assert.Equal(429, manager.CheckPinBeforeBody(Peer, "123456").StatusCode);
        Assert.Null(manager.CheckPinBeforeBody(OtherPeer, "123456"));
        Assert.Equal(400, manager.CheckPinBeforeBody("", "123456").StatusCode);
    }

    [Fact]
    public void Pin_attempt_cache_is_bounded_to_two_hundred_peers()
    {
        var manager = new ReceiveSessionManager(pin: "123456");
        var oldest = "10.0.0.1";
        for (var i = 0; i < 3; i++)
            Assert.Equal(401, manager.CheckPinBeforeBody(oldest, "bad").StatusCode);
        Assert.Equal(429, manager.CheckPinBeforeBody(oldest, "123456").StatusCode);

        for (var i = 0; i < 3; i++)
            Assert.Equal(401, manager.CheckPinBeforeBody("10.0.0.2", "bad").StatusCode);
        for (var host = 3; host <= 200; host++)
            Assert.Equal(401, manager.CheckPinBeforeBody("10.0.0." + host, "bad").StatusCode);
        Assert.Equal(401, manager.CheckPinBeforeBody("10.0.1.1", "bad").StatusCode);
        Assert.Null(manager.CheckPinBeforeBody(oldest, "123456"));
        Assert.Equal(429, manager.CheckPinBeforeBody("10.0.0.2", "123456").StatusCode);
    }

    [Fact]
    public void Reserve_upload_checks_parameters_session_file_token_and_source_ip()
    {
        var manager = new ReceiveSessionManager();
        var (sid, tokens) = Accept(manager, UploadRequest(File("f1")), "f1");
        var token = tokens["f1"];

        Assert.Equal(400, manager.ReserveUpload(Peer, null, "f1", token).StatusCode);
        Assert.Equal(400, manager.ReserveUpload(Peer, sid, null, token).StatusCode);
        Assert.Equal(400, manager.ReserveUpload(Peer, sid, "f1", null).StatusCode);
        Assert.Equal(403, manager.ReserveUpload(OtherPeer, sid, "f1", token).StatusCode);
        Assert.Equal(403, manager.ReserveUpload(Peer, "wrong-session", "f1", token).StatusCode);
        Assert.Equal(403, manager.ReserveUpload(Peer, sid, "missing-file", token).StatusCode);
        Assert.Equal(403, manager.ReserveUpload(Peer, sid, "f1", "wrong-token").StatusCode);
        Assert.True(manager.ReserveUpload(Peer, sid, "f1", token).IsSuccess);
    }

    [Fact]
    public async Task Upload_success_streams_bytes_hashes_and_releases_slot()
    {
        var manager = new ReceiveSessionManager();
        var (sid, tokens) = Accept(manager, UploadRequest(File("f1", 5, HelloHash)), "f1");
        var reserved = manager.ReserveUpload(Peer, sid, "f1", tokens["f1"]);
        Assert.True(reserved.IsSuccess);
        Assert.Equal(5, reserved.Reservation!.ExpectedSize);
        Assert.Equal(HelloHash, reserved.Reservation.ExpectedSha256);
        using var input = new MemoryStream(Encoding.UTF8.GetBytes("hello"));
        using var output = new MemoryStream();
        var reports = new List<long>();

        var transfer = await StreamTransfer.CopyAndHashAsync(input, output, new InlineProgress<long>(reports.Add), CancellationToken.None);
        var finished = manager.FinishUpload(reserved.Reservation, transfer.BytesTransferred, transfer.Sha256Hex);

        Assert.Equal(200, finished.StatusCode);
        Assert.Equal(ReceiveSessionManager.UploadFileStatus.Done, finished.FileStatus);
        Assert.Equal("hello", Encoding.UTF8.GetString(output.ToArray()));
        Assert.Equal(HelloHash, transfer.Sha256Hex);
        Assert.Equal(new[] { 5L }, reports);
        Assert.True(manager.TryBeginPrepare(OtherPeer, null, UploadRequest(File("f2"))).IsPending);
    }

    [Fact]
    public void Checksum_mismatch_returns_422_resets_pending_then_fails_after_three_attempts()
    {
        var manager = new ReceiveSessionManager();
        var (sid, tokens) = Accept(manager, UploadRequest(File("f1", 5, HelloHash)), "f1");
        var wrongHash = ProtocolCrypto.Sha256Hex(Encoding.UTF8.GetBytes("wrong"));

        for (var attempt = 1; attempt <= 3; attempt++)
        {
            var reservation = manager.ReserveUpload(Peer, sid, "f1", tokens["f1"]);
            Assert.True(reservation.IsSuccess, "attempt " + attempt);
            var finish = manager.FinishUpload(reservation.Reservation!, 5, wrongHash);
            Assert.Equal(422, finish.StatusCode);
            Assert.Equal("Checksum mismatch", finish.Message);
            Assert.Equal(attempt < 3 ? ReceiveSessionManager.UploadFileStatus.Pending : ReceiveSessionManager.UploadFileStatus.Failed, finish.FileStatus);
        }

        Assert.Equal(403, manager.ReserveUpload(Peer, sid, "f1", tokens["f1"]).StatusCode);
        Assert.True(manager.TryBeginPrepare(OtherPeer, null, UploadRequest(File("f2"))).IsPending);
    }

    [Fact]
    public void Size_mismatch_returns_500_marks_failed_and_releases_slot()
    {
        var manager = new ReceiveSessionManager();
        var (sid, tokens) = Accept(manager, UploadRequest(File("f1", 5, HelloHash)), "f1");
        var reservation = manager.ReserveUpload(Peer, sid, "f1", tokens["f1"]);
        var finish = manager.FinishUpload(reservation.Reservation!, 4, HelloHash);

        Assert.Equal(500, finish.StatusCode);
        Assert.Equal(ReceiveSessionManager.UploadFileStatus.Failed, finish.FileStatus);
        Assert.True(manager.TryBeginPrepare(OtherPeer, null, UploadRequest(File("f2"))).IsPending);
    }

    [Fact]
    public void Checksum_absent_is_allowed_and_validation_can_be_disabled()
    {
        var manager = new ReceiveSessionManager(verifyChecksums: true);
        var first = Accept(manager, UploadRequest(File("f1", 5, null)), "f1");
        var res = manager.ReserveUpload(Peer, first.SessionId, "f1", first.Tokens["f1"]);
        Assert.Equal(200, manager.FinishUpload(res.Reservation!, 5, "whatever").StatusCode);

        var disabled = new ReceiveSessionManager(verifyChecksums: false);
        var second = Accept(disabled, UploadRequest(File("f2", 5, HelloHash)), "f2");
        var res2 = disabled.ReserveUpload(Peer, second.SessionId, "f2", second.Tokens["f2"]);
        Assert.Equal(200, disabled.FinishUpload(res2.Reservation!, 5, "wrong-hash").StatusCode);
    }

    [Fact]
    public void Different_files_of_one_session_can_upload_concurrently_but_duplicate_reservation_is_forbidden()
    {
        var manager = new ReceiveSessionManager();
        var (sid, tokens) = Accept(manager, UploadRequest(File("f1"), File("f2")), "f1", "f2");
        var first = manager.ReserveUpload(Peer, sid, "f1", tokens["f1"]);
        Assert.True(first.IsSuccess);

        Assert.Equal(403, manager.ReserveUpload(Peer, sid, "f1", tokens["f1"]).StatusCode);
        var second = manager.ReserveUpload(Peer, sid, "f2", tokens["f2"]);
        Assert.True(second.IsSuccess);
        Assert.Equal(200, manager.FinishUpload(second.Reservation!, 5, "x").StatusCode);
        Assert.Equal(409, manager.TryBeginPrepare(OtherPeer, null, UploadRequest(File("f9"))).StatusCode);
        Assert.Equal(200, manager.FinishUpload(first.Reservation!, 5, "x").StatusCode);
        Assert.True(manager.TryBeginPrepare(OtherPeer, null, UploadRequest(File("f9"))).IsPending);
    }

    [Fact]
    public void Aborting_an_upload_returns_file_to_pending_for_retry()
    {
        var manager = new ReceiveSessionManager();
        var (sid, tokens) = Accept(manager, UploadRequest(File("f1")), "f1");
        var first = manager.ReserveUpload(Peer, sid, "f1", tokens["f1"]);
        manager.AbortUpload(first.Reservation!);
        var retry = manager.ReserveUpload(Peer, sid, "f1", tokens["f1"]);
        Assert.True(retry.IsSuccess);
    }

    [Fact]
    public void Cancel_requires_matching_source_and_session_for_active_upload()
    {
        var manager = new ReceiveSessionManager();
        var (sid, tokens) = Accept(manager, UploadRequest(File("f1")), "f1");

        Assert.False(manager.Cancel(OtherPeer, sid));
        Assert.False(manager.Cancel(Peer, "wrong-session"));
        Assert.False(manager.Cancel(Peer, null));
        Assert.Equal(400, manager.ReserveUpload(Peer, null, "f1", tokens["f1"]).StatusCode);

        Assert.True(manager.Cancel(Peer, sid));
        Assert.Equal(403, manager.ReserveUpload(Peer, sid, "f1", tokens["f1"]).StatusCode);
        Assert.True(manager.TryBeginPrepare(OtherPeer, null, UploadRequest(File("f2"))).IsPending);
    }

    [Fact]
    public void Pending_prepare_can_be_cancelled_by_source_ip_without_session_id()
    {
        var manager = new ReceiveSessionManager();
        var start = manager.TryBeginPrepare(Peer, null, UploadRequest(File("f1")));
        Assert.False(manager.Cancel(OtherPeer, null));
        Assert.True(manager.Cancel(Peer, null));
        Assert.Equal(403, manager.AcceptPreparedUpload(start.Pending!.SessionId, new[] { "f1" }).StatusCode);
        Assert.True(manager.TryBeginPrepare(Peer, null, UploadRequest(File("f1"))).IsPending);
    }

    private sealed class InlineProgress<T> : IProgress<T>
    {
        private readonly Action<T> _report;
        public InlineProgress(Action<T> report) => _report = report;
        public void Report(T value) => _report(value);
    }
}
