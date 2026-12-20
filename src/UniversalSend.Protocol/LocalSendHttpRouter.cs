using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Newtonsoft.Json;

namespace UniversalSend.Models.Protocol
{
    public enum IncomingUploadDecisionKind
    {
        Accept,
        Reject,
    }

    public sealed class IncomingUploadDecision
    {
        public IncomingUploadDecisionKind Kind { get; private set; }
        public IList<string> AcceptedFileIds { get; private set; }

        public static IncomingUploadDecision Accept(IEnumerable<string> acceptedFileIds)
        {
            return new IncomingUploadDecision
            {
                Kind = IncomingUploadDecisionKind.Accept,
                AcceptedFileIds = acceptedFileIds == null ? new List<string>() : new List<string>(acceptedFileIds),
            };
        }

        public static IncomingUploadDecision Reject()
        {
            return new IncomingUploadDecision { Kind = IncomingUploadDecisionKind.Reject };
        }

    }

    /// <summary>Open temporary output for one accepted upload. Commit publishes the file.</summary>
    public interface IUploadFileTarget : IDisposable
    {
        Stream Content { get; }
        string SavedFileName { get; }
        Task CommitAsync(CancellationToken cancellationToken);
        Task AbortAsync();
    }

    /// <summary>App-side callbacks. Implementations must not log PINs, tokens or private keys.</summary>
    public interface ILocalSendHost
    {
        DeviceInfoDto GetLocalInfo();
        void OnPeerRegistered(RegisterRequestDto peer, string remoteIp);
        Task<IncomingUploadDecision> RequestUploadConfirmationAsync(PendingUploadPreparation pending,
            CancellationToken cancellationToken);
        Task<IUploadFileTarget> OpenUploadTargetAsync(UploadReservation reservation,
            CancellationToken cancellationToken);
        void OnUploadProgress(UploadReservation reservation, long bytesReceived);
        Task OnUploadFinishedAsync(UploadReservation reservation, UploadFinishResult finish,
            string savedFileName, CancellationToken cancellationToken);
    }

    /// <summary>Maps the fixed LocalSend v2.2 HTTP routes to the receive state machine and app host.</summary>
    public sealed class LocalSendHttpRouter
    {
        public const int MaxRegisterBodyBytes = 64 * 1024;
        public const int MaxPrepareUploadBodyBytes = 64 * 1024 * 1024;

        private const string InfoPath = ProtocolConstants.ApiPrefix + "info";
        private const string RegisterPath = ProtocolConstants.ApiPrefix + "register";
        private const string PrepareUploadPath = ProtocolConstants.ApiPrefix + "prepare-upload";
        private const string UploadPath = ProtocolConstants.ApiPrefix + "upload";
        private const string CancelPath = ProtocolConstants.ApiPrefix + "cancel";

        private readonly ReceiveSessionManager _sessions;
        private readonly ILocalSendHost _host;

        public LocalSendHttpRouter(ReceiveSessionManager sessions, ILocalSendHost host)
        {
            if (sessions == null) throw new ArgumentNullException(nameof(sessions));
            if (host == null) throw new ArgumentNullException(nameof(host));
            _sessions = sessions;
            _host = host;
        }

        public async Task<HttpWireResponse> HandleAsync(HttpWireRequest request, CancellationToken cancellationToken)
        {
            if (request == null) throw new ArgumentNullException(nameof(request));
            switch (request.Path)
            {
                case InfoPath:
                    return await HandleInfoAsync(request, cancellationToken).ConfigureAwait(false);
                case RegisterPath:
                    return await HandleRegisterAsync(request, cancellationToken).ConfigureAwait(false);
                case PrepareUploadPath:
                    return await HandlePrepareUploadAsync(request, cancellationToken).ConfigureAwait(false);
                case UploadPath:
                    return await HandleUploadAsync(request, cancellationToken).ConfigureAwait(false);
                case CancelPath:
                    return HandleCancel(request);
                default:
                    return HttpWireResponse.Error(404, "Not found");
            }
        }

        private Task<HttpWireResponse> HandleInfoAsync(HttpWireRequest request, CancellationToken cancellationToken)
        {
            if (!string.Equals(request.Method, "GET", StringComparison.Ordinal))
                return Task.FromResult(MethodNotAllowed("GET"));
            var local = _host.GetLocalInfo();
            if (local == null)
                return Task.FromResult(HttpWireResponse.Error(500, "Internal server error"));
            return Task.FromResult(HttpWireResponse.Json(200, CopyPublicInfo(local)));
        }

        private async Task<HttpWireResponse> HandleRegisterAsync(HttpWireRequest request,
            CancellationToken cancellationToken)
        {
            if (!string.Equals(request.Method, "POST", StringComparison.Ordinal))
                return MethodNotAllowed("POST");
            RegisterRequestDto dto;
            try
            {
                var body = await request.Body.ReadStringAsync(MaxRegisterBodyBytes, cancellationToken).ConfigureAwait(false);
                dto = ProtocolJson.Deserialize<RegisterRequestDto>(body);
            }
            catch (JsonException)
            {
                return HttpWireResponse.Error(400, "Invalid JSON");
            }
            if (!IsValidRegistration(dto))
                return HttpWireResponse.Error(400, "Invalid register payload");

            if (IsPeerCertificateConsistent(request.IsTls, request.PeerCertificateFingerprint, dto.Fingerprint))
            {
                try
                {
                    _host.OnPeerRegistered(dto, request.PeerAddress);
                }
                catch
                {
                    // A local UI/history failure must not break a successful protocol registration.
                }
            }
            var local = _host.GetLocalInfo();
            if (local == null)
                return HttpWireResponse.Error(500, "Internal server error");
            return HttpWireResponse.Json(200, CopyPublicInfo(local));
        }

        private async Task<HttpWireResponse> HandlePrepareUploadAsync(HttpWireRequest request,
            CancellationToken cancellationToken)
        {
            if (!string.Equals(request.Method, "POST", StringComparison.Ordinal))
                return MethodNotAllowed("POST");
            string pin = null;
            request.Query.TryGetValue("pin", out pin);
            var pinCheck = _sessions.CheckPinBeforeBody(request.PeerAddress, pin);
            if (pinCheck != null)
                return HttpWireResponse.Error(pinCheck.StatusCode, pinCheck.Message);
            PrepareUploadRequestDto dto;
            try
            {
                var body = await request.Body.ReadStringAsync(MaxPrepareUploadBodyBytes, cancellationToken)
                    .ConfigureAwait(false);
                dto = ProtocolJson.Deserialize<PrepareUploadRequestDto>(body);
            }
            catch (JsonException)
            {
                return HttpWireResponse.Error(400, "Invalid JSON");
            }
            if (dto == null || !IsValidRegistration(dto.Info))
                return HttpWireResponse.Error(400, "Invalid prepare-upload payload");
            if (!IsPeerCertificateConsistent(request.IsTls, request.PeerCertificateFingerprint, dto.Info.Fingerprint))
                return HttpWireResponse.Error(403, "Fingerprint does not match the client certificate");

            var start = _sessions.TryBeginPrepare(request.PeerAddress, pin, dto);
            if (!start.IsPending)
                return HttpWireResponse.Error(start.StatusCode, start.Message);
            return await AwaitDecisionAsync(start.Pending, cancellationToken).ConfigureAwait(false);
        }

        private async Task<HttpWireResponse> AwaitDecisionAsync(PendingUploadPreparation pending,
            CancellationToken cancellationToken)
        {
            using (var confirmationCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                Task<IncomingUploadDecision> confirmation;
                try
                {
                    confirmation = _host.RequestUploadConfirmationAsync(pending, confirmationCts.Token);
                }
                catch
                {
                    _sessions.AbandonPreparedUpload(pending.SessionId);
                    return HttpWireResponse.Error(500, "Internal server error");
                }
                if (confirmation == null)
                {
                    _sessions.AbandonPreparedUpload(pending.SessionId);
                    return HttpWireResponse.Error(500, "Internal server error");
                }

                var cancelledBySender = _sessions.GetPendingCancellationTask(pending.SessionId);
                var winner = await Task.WhenAny(confirmation, cancelledBySender).ConfigureAwait(false);
                if (winner != confirmation)
                {
                    confirmationCts.Cancel();
                    Observe(confirmation);
                    _sessions.AbandonPreparedUpload(pending.SessionId);
                    return HttpWireResponse.Error(403, "Cancelled by sender");
                }

                IncomingUploadDecision decision;
                try
                {
                    decision = await confirmation.ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    _sessions.AbandonPreparedUpload(pending.SessionId);
                    throw;
                }
                catch
                {
                    _sessions.AbandonPreparedUpload(pending.SessionId);
                    return HasCompleted(cancelledBySender)
                        ? HttpWireResponse.Error(403, "Cancelled by sender")
                        : HttpWireResponse.Error(500, "Internal server error");
                }
                if (decision == null)
                    decision = IncomingUploadDecision.Reject();

                if (decision.Kind == IncomingUploadDecisionKind.Accept)
                {
                    var accepted = _sessions.AcceptPreparedUpload(pending.SessionId, decision.AcceptedFileIds);
                    if (accepted.StatusCode == 200)
                        return HttpWireResponse.Json(200, accepted.Response);
                    if (accepted.StatusCode == 204)
                        return HttpWireResponse.Empty(204);
                    return HttpWireResponse.Error(accepted.StatusCode, accepted.Message ?? "Rejected");
                }
                _sessions.DeclinePreparedUpload(pending.SessionId);
                return HttpWireResponse.Error(403, "Rejected");
            }
        }

        private async Task<HttpWireResponse> HandleUploadAsync(HttpWireRequest request,
            CancellationToken cancellationToken)
        {
            if (!string.Equals(request.Method, "POST", StringComparison.Ordinal))
                return MethodNotAllowed("POST");
            string sessionId, fileId, token;
            request.Query.TryGetValue("sessionId", out sessionId);
            request.Query.TryGetValue("fileId", out fileId);
            request.Query.TryGetValue("token", out token);
            var reserved = _sessions.ReserveUpload(request.PeerAddress, sessionId, fileId, token);
            if (!reserved.IsSuccess)
                return HttpWireResponse.Error(reserved.StatusCode, reserved.Message);

            var reservation = reserved.Reservation;
            if (request.Body.Length.HasValue && request.Body.Length.Value > reservation.ExpectedSize)
            {
                return await FailUploadAsync(reservation, null, 413, "Payload too large", CancellationToken.None)
                    .ConfigureAwait(false);
            }
            IUploadFileTarget target = null;
            try
            {
                target = await _host.OpenUploadTargetAsync(reservation, cancellationToken).ConfigureAwait(false);
                if (target == null || target.Content == null)
                    throw new IOException("No upload target");
                var progress = new HostProgress(_host, reservation);
                var transfer = await StreamTransfer.CopyAndHashAsync(request.Body.Stream, target.Content,
                    progress, cancellationToken, reservation.ExpectedSize).ConfigureAwait(false);
                var finish = _sessions.FinishUpload(reservation, transfer.BytesTransferred, transfer.Sha256Hex);
                if (finish.StatusCode != 200)
                {
                    await SafeAbortAsync(target).ConfigureAwait(false);
                    await NotifyFinishedAsync(reservation, finish, target.SavedFileName, cancellationToken)
                        .ConfigureAwait(false);
                    return HttpWireResponse.Error(finish.StatusCode, finish.Message);
                }

                try
                {
                    await target.CommitAsync(cancellationToken).ConfigureAwait(false);
                }
                catch
                {
                    await SafeAbortAsync(target).ConfigureAwait(false);
                    var failed = new UploadFinishResult
                    {
                        StatusCode = 500,
                        Message = "Failed to save file",
                        FileStatus = ReceiveSessionManager.UploadFileStatus.Failed,
                    };
                    await NotifyFinishedAsync(reservation, failed, target.SavedFileName, cancellationToken)
                        .ConfigureAwait(false);
                    return HttpWireResponse.Error(500, "Failed to save file");
                }
                await NotifyFinishedAsync(reservation, finish, target.SavedFileName, cancellationToken)
                    .ConfigureAwait(false);
                return HttpWireResponse.Empty(200);
            }
            catch (HttpWireException ex)
            {
                await FailUploadAsync(reservation, target, ex.StatusCode, ex.Message, CancellationToken.None)
                    .ConfigureAwait(false);
                throw;
            }
            catch (OperationCanceledException)
            {
                await FailUploadAsync(reservation, target, 500, "Upload aborted", CancellationToken.None)
                    .ConfigureAwait(false);
                throw;
            }
            catch
            {
                return await FailUploadAsync(reservation, target, 500, "Failed to save file", CancellationToken.None)
                    .ConfigureAwait(false);
            }
            finally
            {
                if (target != null)
                {
                    try { target.Dispose(); } catch { }
                }
            }
        }

        private HttpWireResponse HandleCancel(HttpWireRequest request)
        {
            if (!string.Equals(request.Method, "POST", StringComparison.Ordinal))
                return MethodNotAllowed("POST");
            string sessionId;
            request.Query.TryGetValue("sessionId", out sessionId);
            _sessions.Cancel(request.PeerAddress, sessionId);
            return HttpWireResponse.Empty(200);
        }

        private static DeviceInfoDto CopyPublicInfo(DeviceInfoDto local)
        {
            return new DeviceInfoDto
            {
                Alias = local.Alias ?? "",
                Version = ProtocolConstants.Version,
                DeviceModel = local.DeviceModel,
                DeviceType = local.DeviceType,
                Fingerprint = local.Fingerprint ?? "",
                Download = local.Download,
            };
        }

        private static bool IsValidRegistration(RegisterRequestDto dto)
        {
            return dto != null && !string.IsNullOrWhiteSpace(dto.Fingerprint) &&
                   dto.Port > 0 && dto.Port <= 65535 &&
                   (string.Equals(dto.Protocol, "http", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(dto.Protocol, "https", StringComparison.OrdinalIgnoreCase));
        }

        /// <summary>
        /// Plain HTTP has only the self-reported fingerprint. A TLS connection must present a client
        /// certificate whose SHA-256 matches the fingerprint the peer claims in its payload.
        /// </summary>
        public static bool IsPeerCertificateConsistent(bool isTls, string peerFingerprint, string claimedFingerprint)
        {
            if (!isTls)
                return true;
            return !string.IsNullOrEmpty(peerFingerprint) &&
                   !string.IsNullOrEmpty(claimedFingerprint) &&
                   string.Equals(peerFingerprint, claimedFingerprint, StringComparison.OrdinalIgnoreCase);
        }

        private static HttpWireResponse MethodNotAllowed(string allowedMethod)
        {
            var response = HttpWireResponse.Error(405, "Method not allowed");
            response.Headers["Allow"] = allowedMethod;
            return response;
        }

        private static async Task SafeAbortAsync(IUploadFileTarget target)
        {
            if (target == null)
                return;
            try { await target.AbortAsync().ConfigureAwait(false); } catch { }
        }

        private async Task<HttpWireResponse> FailUploadAsync(UploadReservation reservation,
            IUploadFileTarget target, int statusCode, string message, CancellationToken cancellationToken)
        {
            await SafeAbortAsync(target).ConfigureAwait(false);
            _sessions.AbortUpload(reservation);
            var finish = new UploadFinishResult
            {
                StatusCode = statusCode,
                Message = message,
                FileStatus = ReceiveSessionManager.UploadFileStatus.Failed,
            };
            await NotifyFinishedAsync(reservation, finish, target == null ? null : target.SavedFileName,
                cancellationToken).ConfigureAwait(false);
            return HttpWireResponse.Error(statusCode, message);
        }

        private async Task NotifyFinishedAsync(UploadReservation reservation, UploadFinishResult finish,
            string savedFileName, CancellationToken cancellationToken)
        {
            try
            {
                await _host.OnUploadFinishedAsync(reservation, finish, savedFileName, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch
            {
                // Saving already succeeded/failed; history notification must not change the HTTP result.
            }
        }

        private static void Observe(Task task)
        {
            _ = task.ContinueWith(completed =>
            {
                var ignored = completed.Exception;
            }, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }

        private static bool HasCompleted(Task signal)
        {
            return signal != null && signal.IsCompleted;
        }

        private sealed class HostProgress : IProgress<long>
        {
            private readonly ILocalSendHost _host;
            private readonly UploadReservation _reservation;
            public HostProgress(ILocalSendHost host, UploadReservation reservation)
            {
                _host = host;
                _reservation = reservation;
            }
            public void Report(long value)
            {
                _host.OnUploadProgress(_reservation, value);
            }
        }
    }
}
