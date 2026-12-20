using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace UniversalSend.Models.Protocol
{
    /// <summary>Sending-side LocalSend v2.2 operations used by the task layer and sender pages.</summary>
    public interface ILocalSendV2Client
    {
        Task<DeviceInfoDto> RegisterAsync(LocalSendPeer peer, RegisterRequestDto localInfo,
            CancellationToken cancellationToken = default(CancellationToken));

        Task<DeviceInfoDto> GetInfoAsync(LocalSendPeer peer,
            CancellationToken cancellationToken = default(CancellationToken));

        Task<PrepareUploadResponseDto> PrepareUploadAsync(LocalSendPeer peer,
            PrepareUploadRequestDto uploadRequest, string pin = null,
            CancellationToken cancellationToken = default(CancellationToken));

        Task UploadAsync(LocalSendPeer peer, string sessionId, string fileId, string token, Stream content,
            long contentLength, IProgress<long> progress = null,
            CancellationToken cancellationToken = default(CancellationToken));

        Task CancelAsync(LocalSendPeer peer, string sessionId,
            CancellationToken cancellationToken = default(CancellationToken));
    }
}
