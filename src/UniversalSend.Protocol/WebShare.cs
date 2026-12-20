using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace UniversalSend.Models.Protocol
{
    public sealed class WebShareItem
    {
        public string Id { get; set; } = "";
        public string FileName { get; set; } = "";
        public long Size { get; set; }
        public string FileType { get; set; } = "application/octet-stream";
        public Func<Task<Stream>> OpenReadAsync { get; set; }

        public FileDto ToFileDto()
        {
            return new FileDto
            {
                Id = Id,
                FileName = FileName,
                Size = Size,
                FileType = string.IsNullOrWhiteSpace(FileType) ? "application/octet-stream" : FileType,
            };
        }
    }

    public sealed class WebShareSession
    {
        private readonly Dictionary<string, WebShareItem> _files =
            new Dictionary<string, WebShareItem>(StringComparer.Ordinal);

        public WebShareSession(IEnumerable<WebShareItem> items)
        {
            if (items == null)
                throw new ArgumentNullException(nameof(items));
            foreach (var item in items)
            {
                if (item == null || string.IsNullOrEmpty(item.Id) || string.IsNullOrEmpty(item.FileName))
                    continue;
                if (_files.ContainsKey(item.Id))
                    throw new ArgumentException("Duplicate web share file id: " + item.Id, nameof(items));
                _files[item.Id] = item;
            }
            if (_files.Count == 0)
                throw new ArgumentException("At least one file is required.", nameof(items));
            SessionId = ProtocolCrypto.CreateRandomToken(16);
        }

        public string SessionId { get; private set; }

        public IReadOnlyDictionary<string, WebShareItem> Files
        {
            get { return _files; }
        }

        public WebShareItem FindFile(string fileId)
        {
            WebShareItem item;
            return !string.IsNullOrEmpty(fileId) && _files.TryGetValue(fileId, out item) ? item : null;
        }

        public PrepareDownloadResponseDto CreateDownloadResponse(DeviceInfoDto info)
        {
            var copy = info == null ? new DeviceInfoDto() : new DeviceInfoDto
            {
                Alias = info.Alias,
                Version = info.Version,
                DeviceModel = info.DeviceModel,
                DeviceType = info.DeviceType,
                Fingerprint = info.Fingerprint,
            };
            copy.Download = true;
            var files = new Dictionary<string, FileDto>(StringComparer.Ordinal);
            foreach (var pair in _files)
                files[pair.Key] = pair.Value.ToFileDto();
            return new PrepareDownloadResponseDto
            {
                Info = copy,
                SessionId = SessionId,
                Files = files,
            };
        }
    }

    public sealed class WebShareHttpRouter
    {
        public const string PrepareDownloadPath = "/api/localsend/v2/prepare-download";
        public const string DownloadPath = "/api/localsend/v2/download";
        public const string InfoPath = "/api/localsend/v2/info";

        private readonly WebShareSession _session;
        private readonly Func<DeviceInfoDto> _infoFactory;

        public WebShareHttpRouter(WebShareSession session, Func<DeviceInfoDto> infoFactory)
        {
            if (session == null)
                throw new ArgumentNullException(nameof(session));
            _session = session;
            _infoFactory = infoFactory ?? (() => new DeviceInfoDto());
        }

        public async Task<HttpWireResponse> HandleAsync(HttpWireRequest request, CancellationToken cancellationToken)
        {
            if (request == null)
                throw new ArgumentNullException(nameof(request));
            var path = request.Path ?? "";
            if (path == "/" || path == "/index.html")
            {
                if (!IsMethod(request, "GET"))
                    return MethodNotAllowed();
                return new HttpWireResponse
                {
                    StatusCode = 200,
                    ContentType = "text/html; charset=utf-8",
                    Body = Encoding.UTF8.GetBytes(PageHtml),
                };
            }
            if (path == InfoPath)
            {
                if (!IsMethod(request, "GET"))
                    return MethodNotAllowed();
                return HttpWireResponse.Json(200, CreateInfo());
            }
            if (path == PrepareDownloadPath)
            {
                if (!IsMethod(request, "POST"))
                    return MethodNotAllowed();
                var response = HttpWireResponse.Json(200,
                    _session.CreateDownloadResponse(CreateInfo()));
                response.Headers["Cache-Control"] = "no-store";
                return response;
            }
            if (path == DownloadPath)
            {
                if (!IsMethod(request, "GET"))
                    return MethodNotAllowed();
                return await DownloadAsync(request).ConfigureAwait(false);
            }
            return HttpWireResponse.Error(404, "Not found");
        }

        private DeviceInfoDto CreateInfo()
        {
            var info = _infoFactory() ?? new DeviceInfoDto();
            return new DeviceInfoDto
            {
                Alias = info.Alias ?? "",
                Version = info.Version ?? ProtocolConstants.Version,
                DeviceModel = info.DeviceModel,
                DeviceType = info.DeviceType,
                Fingerprint = info.Fingerprint ?? "",
                Download = true,
            };
        }

        private async Task<HttpWireResponse> DownloadAsync(HttpWireRequest request)
        {
            var query = request.Query ?? new Dictionary<string, string>();
            string sessionId;
            string fileId;
            query.TryGetValue("sessionId", out sessionId);
            query.TryGetValue("fileId", out fileId);
            if (string.IsNullOrEmpty(sessionId) || string.IsNullOrEmpty(fileId))
                return HttpWireResponse.Error(400, "sessionId and fileId are required");
            if (!string.Equals(sessionId, _session.SessionId, StringComparison.Ordinal))
                return HttpWireResponse.Error(403, "Forbidden");
            var item = _session.FindFile(fileId);
            if (item == null || item.OpenReadAsync == null)
                return HttpWireResponse.Error(403, "Forbidden");
            Stream stream;
            try
            {
                stream = await item.OpenReadAsync().ConfigureAwait(false);
            }
            catch
            {
                return HttpWireResponse.Error(500, "Could not open the file");
            }
            if (stream == null)
                return HttpWireResponse.Error(500, "Could not open the file");
            var response = new HttpWireResponse
            {
                StatusCode = 200,
                ContentType = "application/octet-stream",
                StreamFactory = () => stream,
                ContentLength = item.Size,
            };
            response.Headers["Content-Disposition"] = BuildContentDisposition(item.FileName);
            return response;
        }

        private static bool IsMethod(HttpWireRequest request, string method)
        {
            return string.Equals(request.Method, method, StringComparison.OrdinalIgnoreCase);
        }

        private static HttpWireResponse MethodNotAllowed()
        {
            return HttpWireResponse.Error(405, "Method not allowed");
        }

        private static string BuildContentDisposition(string fileName)
        {
            var name = string.IsNullOrEmpty(fileName) ? "file" : fileName;
            var ascii = new StringBuilder();
            foreach (var ch in name)
            {
                if (ch >= 32 && ch < 127 && ch != '"' && ch != '\\')
                    ascii.Append(ch);
                else
                    ascii.Append('_');
            }
            if (ascii.Length == 0)
                ascii.Append("file");
            return "attachment; filename=\"" + ascii + "\"; filename*=UTF-8''" + Uri.EscapeDataString(name);
        }

        private const string PageHtml = @"<!DOCTYPE html>
<html lang='en'>
<head>
<meta charset='utf-8'>
<meta name='viewport' content='width=device-width, initial-scale=1'>
<title>UniversalSend Extended</title>
<style>
body { font-family: system-ui, sans-serif; margin: 24px; line-height: 1.5; }
a { display: block; margin: 12px 0; padding: 12px; border: 1px solid #888; border-radius: 4px; color: inherit; }
</style>
</head>
<body>
<h1>UniversalSend Extended</h1>
<p id='status'>Loading files…</p>
<div id='files'></div>
<script>
const status = document.getElementById('status');
const files = document.getElementById('files');
fetch('/api/localsend/v2/prepare-download', { method: 'POST' })
  .then(async (response) => { if (!response.ok) throw new Error('HTTP ' + response.status); return response.json(); })
  .then((data) => {
    const alias = data.info && data.info.alias ? data.info.alias : 'this device';
    status.textContent = 'Files offered by ' + alias + '. Select a file to download:';
    Object.keys(data.files || {}).forEach((id) => {
      const file = data.files[id];
      const link = document.createElement('a');
      link.href = '/api/localsend/v2/download?sessionId=' + encodeURIComponent(data.sessionId) + '&fileId=' + encodeURIComponent(id);
      link.textContent = file.fileName + ' (' + file.size + ' bytes)';
      files.appendChild(link);
    });
  })
  .catch((error) => { status.textContent = 'Could not load the file list: ' + error.message; });
</script>
</body>
</html>";
    }
}
