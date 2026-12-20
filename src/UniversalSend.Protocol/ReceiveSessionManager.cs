using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

namespace UniversalSend.Models.Protocol
{
    public sealed class PendingUploadPreparation
    {
        public string SessionId { get; private set; }
        public string PeerIp { get; private set; }
        public RegisterRequestDto Sender { get; private set; }
        public IReadOnlyDictionary<string, FileDto> Files { get; private set; }

        internal PendingUploadPreparation(string sessionId, string peerIp, RegisterRequestDto sender,
            Dictionary<string, FileDto> files)
        {
            SessionId = sessionId;
            PeerIp = peerIp;
            Sender = sender;
            Files = files;
        }
    }

    public sealed class PrepareUploadStartResult
    {
        public int StatusCode { get; private set; }
        public string Message { get; private set; }
        public PendingUploadPreparation Pending { get; private set; }
        public bool IsPending { get { return Pending != null; } }

        internal static PrepareUploadStartResult Error(int statusCode, string message)
        {
            return new PrepareUploadStartResult { StatusCode = statusCode, Message = message };
        }

        internal static PrepareUploadStartResult Waiting(PendingUploadPreparation pending)
        {
            return new PrepareUploadStartResult { Pending = pending };
        }
    }

    public sealed class PrepareUploadResult
    {
        public int StatusCode { get; internal set; }
        public string Message { get; internal set; }
        public PrepareUploadResponseDto Response { get; internal set; }

        internal static PrepareUploadResult Status(int statusCode, string message = null)
        {
            return new PrepareUploadResult { StatusCode = statusCode, Message = message };
        }
    }

    public sealed class UploadStartResult
    {
        public int StatusCode { get; internal set; }
        public string Message { get; internal set; }
        public UploadReservation Reservation { get; internal set; }
        public bool IsSuccess { get { return Reservation != null; } }

        internal static UploadStartResult Error(int statusCode, string message)
        {
            return new UploadStartResult { StatusCode = statusCode, Message = message };
        }
    }

    public sealed class UploadReservation
    {
        public string SessionId { get; internal set; }
        public string FileId { get; internal set; }
        public string Token { get; internal set; }
        public string PeerIp { get; internal set; }
        public RegisterRequestDto Sender { get; internal set; }
        public long ExpectedSize { get; internal set; }
        public string ExpectedSha256 { get; internal set; }
        public FileDto File { get; internal set; }
        internal object SessionHandle { get; set; }
    }

    public sealed class UploadFinishResult
    {
        public int StatusCode { get; internal set; }
        public string Message { get; internal set; }
        public ReceiveSessionManager.UploadFileStatus FileStatus { get; internal set; }
    }

    /// <summary>
    /// State for protocol v2.2 incoming uploads. One global session may be pending
    /// confirmation or active; accepted files of an active session may upload in parallel.
    /// This class is transport-independent and thread-safe.
    /// </summary>
    public sealed class ReceiveSessionManager
    {
        private const int TokenBytes = 16;
        private const int MaxPinAttempts = 3;
        private const int MaxChecksumAttempts = 3;
        private const int MaxTrackedPinPeers = 200;

        public enum UploadFileStatus
        {
            Pending,
            Receiving,
            Done,
            Failed,
        }

        private sealed class PendingState
        {
            public string SessionId;
            public string PeerIp;
            public RegisterRequestDto Sender;
            public Dictionary<string, FileDto> Files;
        }

        private sealed class ActiveFile
        {
            public FileDto Dto;
            public string Token;
            public UploadFileStatus Status;
            public int Attempts;
        }

        private sealed class ActiveState
        {
            public string SessionId;
            public string PeerIp;
            public RegisterRequestDto Sender;
            public Dictionary<string, ActiveFile> Files;
        }

        private sealed class PinAttempt
        {
            public int Count;
            public long LastFailure;
        }

        private readonly object _gate = new object();
        private readonly string _pin;
        private readonly bool _verifyChecksums;
        private readonly Dictionary<string, PinAttempt> _pinAttempts =
            new Dictionary<string, PinAttempt>(StringComparer.OrdinalIgnoreCase);
        private long _pinFailureSequence;
        private PendingState _pending;
        private TaskCompletionSource<bool> _pendingCancelled;
        private ActiveState _active;

        public ReceiveSessionManager(string pin = null, bool verifyChecksums = true)
        {
            _pin = pin;
            _verifyChecksums = verifyChecksums;
        }

        public bool HasPendingUpload
        {
            get { lock (_gate) { return _pending != null; } }
        }

        public bool HasActiveUpload
        {
            get { lock (_gate) { return _active != null; } }
        }

        public PrepareUploadStartResult CheckPinBeforeBody(string peerIp, string pin)
        {
            if (string.IsNullOrEmpty(peerIp))
                return PrepareUploadStartResult.Error(400, "Invalid peer address");
            lock (_gate)
            {
                return CheckPinLocked(peerIp, pin);
            }
        }

        public PrepareUploadStartResult TryBeginPrepare(string peerIp, string pin, PrepareUploadRequestDto request)
        {
            if (request == null)
                return PrepareUploadStartResult.Error(400, "Invalid body");
            if (string.IsNullOrEmpty(peerIp))
                return PrepareUploadStartResult.Error(400, "Invalid peer address");

            lock (_gate)
            {
                var pinError = CheckPinLocked(peerIp, pin);
                if (pinError != null)
                    return pinError;
                if (request.Files == null || request.Files.Count == 0)
                    return PrepareUploadStartResult.Error(400, "No files provided");

                foreach (var pair in request.Files)
                {
                    var file = pair.Value;
                    if (string.IsNullOrEmpty(pair.Key) || file == null || file.Id != pair.Key ||
                        string.IsNullOrEmpty(file.FileName) || file.Size < 0)
                        return PrepareUploadStartResult.Error(400, "Invalid files");
                }
                if (_pending != null || _active != null)
                    return PrepareUploadStartResult.Error(409, "Blocked by another session");

                var sessionId = ProtocolCrypto.CreateRandomToken(TokenBytes);
                var files = request.Files.ToDictionary(pair => pair.Key, pair => pair.Value);
                _pending = new PendingState
                {
                    SessionId = sessionId,
                    PeerIp = peerIp,
                    Sender = request.Info,
                    Files = files,
                };
                _pendingCancelled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                return PrepareUploadStartResult.Waiting(new PendingUploadPreparation(
                    sessionId, peerIp, request.Info, new Dictionary<string, FileDto>(files)));
            }
        }

        public PrepareUploadResult AcceptPreparedUpload(string sessionId, IEnumerable<string> acceptedIds)
        {
            lock (_gate)
            {
                if (_pending == null || !string.Equals(_pending.SessionId, sessionId, StringComparison.Ordinal))
                    return PrepareUploadResult.Status(403, "Rejected");

                var pending = _pending;
                var accepted = acceptedIds == null
                    ? new HashSet<string>(StringComparer.Ordinal)
                    : new HashSet<string>(acceptedIds, StringComparer.Ordinal);
                var files = new Dictionary<string, ActiveFile>(StringComparer.Ordinal);
                foreach (var pair in pending.Files)
                {
                    if (!accepted.Contains(pair.Key))
                        continue;
                    files[pair.Key] = new ActiveFile
                    {
                        Dto = pair.Value,
                        Token = ProtocolCrypto.CreateRandomToken(TokenBytes),
                        Status = UploadFileStatus.Pending,
                    };
                }

                _pending = null;
                _pendingCancelled = null;
                if (files.Count == 0)
                    return PrepareUploadResult.Status(204);

                _active = new ActiveState
                {
                    SessionId = pending.SessionId,
                    PeerIp = pending.PeerIp,
                    Sender = pending.Sender,
                    Files = files,
                };
                var tokens = files.ToDictionary(pair => pair.Key, pair => pair.Value.Token);
                return new PrepareUploadResult
                {
                    StatusCode = 200,
                    Response = new PrepareUploadResponseDto { SessionId = pending.SessionId, Files = tokens },
                };
            }
        }

        public PrepareUploadResult DeclinePreparedUpload(string sessionId)
        {
            TaskCompletionSource<bool> signal = null;
            lock (_gate)
            {
                if (_pending != null && string.Equals(_pending.SessionId, sessionId, StringComparison.Ordinal))
                {
                    _pending = null;
                    signal = _pendingCancelled;
                    _pendingCancelled = null;
                }
            }
            Signal(signal);
            return PrepareUploadResult.Status(403, "Rejected");
        }

        public void AbandonPreparedUpload(string sessionId)
        {
            TaskCompletionSource<bool> signal = null;
            lock (_gate)
            {
                if (_pending != null && string.Equals(_pending.SessionId, sessionId, StringComparison.Ordinal))
                {
                    _pending = null;
                    signal = _pendingCancelled;
                    _pendingCancelled = null;
                }
            }
            Signal(signal);
        }

        public Task GetPendingCancellationTask(string sessionId)
        {
            lock (_gate)
            {
                if (_pending != null && string.Equals(_pending.SessionId, sessionId, StringComparison.Ordinal) &&
                    _pendingCancelled != null)
                    return _pendingCancelled.Task;
            }
            return Task.FromResult(true);
        }

        public UploadStartResult ReserveUpload(string peerIp, string sessionId, string fileId, string token)
        {
            if (string.IsNullOrEmpty(sessionId) || string.IsNullOrEmpty(fileId) || string.IsNullOrEmpty(token))
                return UploadStartResult.Error(400, "Missing parameters");

            lock (_gate)
            {
                if (_active == null || !string.Equals(_active.SessionId, sessionId, StringComparison.Ordinal) ||
                    !string.Equals(_active.PeerIp, peerIp, StringComparison.OrdinalIgnoreCase))
                    return UploadStartResult.Error(403, "Invalid session or token");

                ActiveFile file;
                if (!_active.Files.TryGetValue(fileId, out file) || !FixedTimeEquals(file.Token, token))
                    return UploadStartResult.Error(403, "Invalid session or token");
                if (file.Status != UploadFileStatus.Pending)
                    return UploadStartResult.Error(403, "File is not pending");

                file.Status = UploadFileStatus.Receiving;
                return new UploadStartResult
                {
                    StatusCode = 200,
                    Reservation = new UploadReservation
                    {
                        SessionId = _active.SessionId,
                        FileId = fileId,
                        Token = file.Token,
                        PeerIp = _active.PeerIp,
                        Sender = _active.Sender,
                        ExpectedSize = file.Dto.Size,
                        ExpectedSha256 = file.Dto.Sha256,
                        File = file.Dto,
                        SessionHandle = _active,
                    },
                };
            }
        }

        public UploadFinishResult FinishUpload(UploadReservation reservation, long bytesReceived, string computedSha256)
        {
            lock (_gate)
            {
                ActiveFile file;
                if (!TryGetReceivingFileLocked(reservation, out file))
                    return new UploadFinishResult { StatusCode = 403, Message = "Session is no longer active", FileStatus = UploadFileStatus.Failed };

                if (bytesReceived != file.Dto.Size)
                {
                    file.Status = UploadFileStatus.Failed;
                    ClearSlotIfFinishedLocked();
                    return new UploadFinishResult { StatusCode = 500, Message = "File size mismatch", FileStatus = file.Status };
                }

                if (_verifyChecksums && !string.IsNullOrEmpty(file.Dto.Sha256) &&
                    !string.Equals(file.Dto.Sha256, computedSha256, StringComparison.OrdinalIgnoreCase))
                {
                    file.Attempts++;
                    file.Status = file.Attempts >= MaxChecksumAttempts ? UploadFileStatus.Failed : UploadFileStatus.Pending;
                    ClearSlotIfFinishedLocked();
                    return new UploadFinishResult { StatusCode = 422, Message = "Checksum mismatch", FileStatus = file.Status };
                }

                file.Status = UploadFileStatus.Done;
                ClearSlotIfFinishedLocked();
                return new UploadFinishResult { StatusCode = 200, Message = "", FileStatus = file.Status };
            }
        }

        public void AbortUpload(UploadReservation reservation)
        {
            lock (_gate)
            {
                ActiveFile file;
                if (TryGetReceivingFileLocked(reservation, out file))
                    file.Status = UploadFileStatus.Pending;
            }
        }

        public bool Cancel(string peerIp, string sessionId)
        {
            TaskCompletionSource<bool> signal = null;
            bool cancelled = false;
            lock (_gate)
            {
                if (_pending != null && string.Equals(_pending.PeerIp, peerIp, StringComparison.OrdinalIgnoreCase) &&
                    (string.IsNullOrEmpty(sessionId) || string.Equals(_pending.SessionId, sessionId, StringComparison.Ordinal)))
                {
                    _pending = null;
                    signal = _pendingCancelled;
                    _pendingCancelled = null;
                    cancelled = true;
                }
                else if (_active != null && !string.IsNullOrEmpty(sessionId) &&
                    string.Equals(_active.PeerIp, peerIp, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(_active.SessionId, sessionId, StringComparison.Ordinal))
                {
                    _active = null;
                    cancelled = true;
                }
            }
            Signal(signal);
            return cancelled;
        }

        /// <summary>Aborts the active session from the receiver UI; in-flight uploads then fail with 403.</summary>
        public bool CancelActiveFromLocal()
        {
            lock (_gate)
            {
                if (_active == null)
                    return false;
                _active = null;
                return true;
            }
        }

        private PrepareUploadStartResult CheckPinLocked(string peerIp, string pin)
        {
            if (_pin == null)
                return null;
            PinAttempt attempt;
            _pinAttempts.TryGetValue(peerIp, out attempt);
            if (attempt != null && attempt.Count >= MaxPinAttempts)
                return PrepareUploadStartResult.Error(429, "Too many requests");
            if (pin == null)
                return PrepareUploadStartResult.Error(401, "PIN required");
            if (!FixedTimeEquals(_pin, pin))
            {
                RememberPinFailureLocked(peerIp);
                return PrepareUploadStartResult.Error(401, "Invalid PIN");
            }
            _pinAttempts.Remove(peerIp);
            return null;
        }

        private void RememberPinFailureLocked(string peerIp)
        {
            PinAttempt attempt;
            if (!_pinAttempts.TryGetValue(peerIp, out attempt))
            {
                attempt = new PinAttempt();
                _pinAttempts[peerIp] = attempt;
            }
            attempt.Count++;
            attempt.LastFailure = ++_pinFailureSequence;
            if (_pinAttempts.Count <= MaxTrackedPinPeers)
                return;

            string oldestKey = null;
            long oldestSequence = long.MaxValue;
            foreach (var pair in _pinAttempts)
            {
                if (pair.Value.LastFailure < oldestSequence)
                {
                    oldestSequence = pair.Value.LastFailure;
                    oldestKey = pair.Key;
                }
            }
            if (oldestKey != null)
                _pinAttempts.Remove(oldestKey);
        }

        private bool TryGetReceivingFileLocked(UploadReservation reservation, out ActiveFile file)
        {
            file = null;
            if (reservation == null || _active == null || !ReferenceEquals(reservation.SessionHandle, _active))
                return false;
            if (!_active.Files.TryGetValue(reservation.FileId, out file))
                return false;
            return file.Status == UploadFileStatus.Receiving &&
                   FixedTimeEquals(file.Token, reservation.Token);
        }

        private void ClearSlotIfFinishedLocked()
        {
            if (_active != null && _active.Files.Values.All(file =>
                    file.Status == UploadFileStatus.Done || file.Status == UploadFileStatus.Failed))
                _active = null;
        }

        private static void Signal(TaskCompletionSource<bool> signal)
        {
            if (signal != null)
                signal.TrySetResult(true);
        }

        private static bool FixedTimeEquals(string left, string right)
        {
            if (left == null || right == null)
                return false;
            var diff = left.Length ^ right.Length;
            var length = Math.Min(left.Length, right.Length);
            for (var i = 0; i < length; i++)
                diff |= left[i] ^ right[i];
            return diff == 0 && left.Length == right.Length;
        }
    }
}
